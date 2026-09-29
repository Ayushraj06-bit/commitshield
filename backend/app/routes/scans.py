from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select

from app import checks
from app.auth import CIRepository, CurrentUser
from app.db import DB
from app.engine import DecisionDoc
from app.ingest import decision_doc, ingest
from app.models import Decision, Finding, Repository, Scan
from app.normalize.schema import Severity, Tool
from app.queries import SEVERITY_SORT, PageParams, paginate, scan_fields
from app.schemas import FindingDetail, FindingOut, Page, ScanDetail, UploadPayload, UploadResult

router = APIRouter(prefix="/api", tags=["scans"])


@router.post(
    "/scans/results",
    response_model=UploadResult,
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {"model": UploadResult, "description": "Replay: identical results were already recorded"},
        401: {"description": "Missing or unknown CI token"},
        403: {"description": "CI token belongs to a different repository"},
        409: {"description": "Different results already recorded for this commit and scan type"},
        413: {"description": "Upload larger than MAX_UPLOAD_BYTES"},
    },
)
def upload_results(payload: UploadPayload, repo: CIRepository, db: DB, response: Response):
    """CI upload (auth: `Bearer cst_...` per-repository token). Idempotent on repository + commit_sha + scan_type.

    Raw scanner JSON is normalized, deduplicated and redacted here, then judged by the repository's
    current policy. Missing, failed or malformed scanner output fails closed on protected branches.
    The decision is then published as the \"CommitShield\" check run on the commit (GitHub App)."""
    scan, decision, count, created = ingest(db, repo, payload)
    if not created:
        response.status_code = status.HTTP_200_OK
    # Also on replays: a CI re-run then repairs a check run whose first publish failed.
    check_run = checks.publish_decision(db, repo, scan, decision)
    return UploadResult(scan_id=scan.id, created=created, finding_count=count, check_run=check_run,
                        decision=decision_doc(decision, scan, repo.full_name))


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
                         source_ids=f.source_ids, first_seen=f.first_seen, last_seen=f.last_seen,
                         repository_id=row.repository_id, repository=row.full_name, commit_sha=row.commit_sha)
