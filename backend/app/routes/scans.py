from typing import Annotated, Literal, get_args

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select

from app import checks, notify, reports
from app.auth import CICallerDep, CurrentUser
from app.db import DB
from app.engine import DecisionDoc
from app.audit import audit
from app.ingest import decision_doc, ingest
from app.routes.exceptions import latest_for
from app.models import Decision, Finding, Repository, Scan
from app.normalize.schema import Severity, Tool
from app.queries import SEVERITY_SORT, PageParams, paginate, scan_fields
from app.schemas import (
    FindingDetail, FindingOut, Page, RawScannerOutput, ScanDetail, UploadPayload, UploadResult,
)

router = APIRouter(prefix="/api", tags=["scans"])


@router.post(
    "/scans/results",
    response_model=UploadResult,
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {"model": UploadResult, "description": "Replay: identical results were already recorded"},
        401: {"description": "Missing or invalid CI credentials (OIDC token or CI token)"},
        403: {"description": "Credentials belong to a different repository, or the OIDC token is not from the "
                              "repository's CommitShield workflow on its default branch"},
        409: {"description": "Different results already recorded for this commit and scan type"},
        413: {"description": "Upload larger than MAX_UPLOAD_BYTES"},
    },
)
def upload_results(payload: UploadPayload, caller: CICallerDep, db: DB, response: Response):
    """CI upload. Auth: a GitHub Actions OIDC token from the repository's CommitShield workflow on its default
    branch (preferred), or a per-repository CI token `Bearer cst_...`. Idempotent on repository + commit_sha + scan_type.

    Raw scanner JSON is normalized, deduplicated and redacted here, then judged by the repository's
    current policy. Missing, failed or malformed scanner output fails closed on protected branches.
    The decision is then published as the \"CommitShield\" check run on the commit (GitHub App)."""
    repo = caller.repo
    scan, decision, count, created = ingest(db, repo, payload, auth=caller.method, run=caller.run)
    if not created:
        response.status_code = status.HTTP_200_OK
    # Also on replays: a CI re-run then repairs a check run whose first publish failed.
    check_run = checks.publish_decision(db, repo, scan, decision)
    doc = decision_doc(decision, scan, repo.full_name)
    notifications = notify.after_decision(db, repo, scan, doc, created)
    return UploadResult(scan_id=scan.id, created=created, finding_count=count, check_run=check_run,
                        notifications=notifications, decision=doc)


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: int, db: DB, user: CurrentUser):
    row = db.execute(select(Scan, Repository.full_name).join(Repository).where(Scan.id == scan_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Scan {scan_id} not found")
    decision = db.scalar(select(Decision).where(Decision.scan_id == scan_id))
    count = db.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id))
    return ScanDetail(
        **scan_fields(row.Scan),
        outcome=decision.outcome if decision else None,
        risk_score=decision.risk_score if decision else None,
        repository=row.full_name,
        tool_versions=row.Scan.tool_versions_json,
        finding_count=count,
        decision=decision_doc(decision, row.Scan, row.full_name) if decision else None,
    )


@router.get("/scans/{scan_id}/decision", response_model=DecisionDoc)
def get_decision(scan_id: int, db: DB, user: CurrentUser):
    """The stored decision: outcome, reasons (rule, finding IDs, explanation), counts, scanner statuses."""
    row = db.execute(select(Decision, Scan, Repository.full_name).join(Scan, Scan.id == Decision.scan_id)
                     .join(Repository, Repository.id == Scan.repository_id).where(Decision.scan_id == scan_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No decision for scan {scan_id}")
    return decision_doc(row.Decision, row.Scan, row.full_name)


@router.get("/scans/{scan_id}/raw-output", response_model=list[RawScannerOutput])
def get_raw_output(scan_id: int, db: DB, user: CurrentUser):
    """What each scanner printed: stdout (the JSON CI uploaded, or a failed run's output) and stderr, with
    secret-looking values masked, plus the scanner's status and exit code. Empty for scans uploaded before
    CommitShield kept raw output."""
    row = db.execute(select(Scan.raw_outputs_json, Decision.scanner_statuses)
                     .outerjoin(Decision, Decision.scan_id == Scan.id).where(Scan.id == scan_id)).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Scan {scan_id} not found")
    if not row.raw_outputs_json:
        return []
    statuses = {s["tool"]: s for s in row.scanner_statuses or []}
    return [RawScannerOutput(tool=tool, status=statuses.get(tool, {}).get("status", "missing"),
                             exit_code=statuses.get(tool, {}).get("exit_code"), **row.raw_outputs_json[tool])
            for tool in get_args(Tool) if tool in row.raw_outputs_json]


@router.get("/scans/{scan_id}/findings", response_model=Page[FindingOut])
def list_findings(
    scan_id: int,
    db: DB,
    user: CurrentUser,
    params: PageParams,
    severity: Annotated[list[Severity] | None, Query(description="Repeat to match several")] = None,
    tool: Tool | None = None,
    status_: Annotated[Literal["open", "excepted", "fixed"] | None, Query(alias="status")] = None,
    file: Annotated[str | None, Query(max_length=1024, description="File path prefix")] = None,
):
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Scan {scan_id} not found")
    stmt = select(Finding).where(Finding.scan_id == scan_id)
    if severity:
        stmt = stmt.where(Finding.severity.in_([s.value for s in severity]))
    if tool:
        stmt = stmt.where(Finding.source_tool == tool)
    if status_:
        stmt = stmt.where(Finding.status == status_)
    if file:
        stmt = stmt.where(Finding.file_path.startswith(file, autoescape=True))
    stmt = stmt.order_by(SEVERITY_SORT, Finding.file_path, Finding.line_start, Finding.id)
    return paginate(db, stmt, params, lambda r: FindingOut.model_validate(r.Finding))


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int, db: DB, user: CurrentUser):
    row = db.execute(
        select(Finding, Scan.repository_id, Scan.commit_sha, Repository.full_name)
        .join(Scan, Scan.id == Finding.scan_id).join(Repository, Repository.id == Scan.repository_id)
        .where(Finding.id == finding_id)
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Finding {finding_id} not found")
    f = row.Finding
    return FindingDetail(**FindingOut.model_validate(f).model_dump(), remediation=f.remediation,
                         reference_url=f.reference_url, snippet=f.snippet, source_ids=f.source_ids,
                         first_seen=f.first_seen, last_seen=f.last_seen, repository_id=row.repository_id,
                         repository=row.full_name, commit_sha=row.commit_sha,
                         exception=latest_for(db, row.repository_id, f.fingerprint, f.track_key))


REPORT_TYPES = {"json": "application/json", "csv": "text/csv; charset=utf-8", "pdf": "application/pdf"}


@router.get("/scans/{scan_id}/report", response_class=Response,
            responses={200: {"content": {t: {} for t in REPORT_TYPES.values()},
                             "description": "The report file (attachment)"}})
def scan_report(scan_id: int, db: DB, user: CurrentUser, format: Literal["json", "csv", "pdf"] = "json"):
    """Export a scan: decision, reasons, counts, policy and tool versions, and findings. Secrets redacted."""
    data = reports.collect(db, scan_id)
    body = {"json": reports.to_json, "csv": reports.to_csv, "pdf": reports.to_pdf}[format](data)
    audit(db, user.id, "report.exported", "scan", scan_id, format=format)
    db.commit()
    return Response(body, media_type=REPORT_TYPES[format], headers={
        "Content-Disposition": f'attachment; filename="commitshield-scan-{scan_id}.{format}"',
        "Cache-Control": "no-store"})
