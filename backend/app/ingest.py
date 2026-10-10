"""CI upload -> scan + findings + engine decision, in one transaction. Parses scanner JSON only; never runs repo code."""

import hashlib
import json
from datetime import UTC, datetime
from typing import get_args

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import engine
from app.audit import audit
from app.models import Decision, Finding, Policy, PolicyException, Repository, Scan
from app.normalize import normalize
from app.normalize.schema import ScannerOutputError, Tool
from app.policy import DEFAULT_TEMPLATE, PolicyDocument, templates
from app.redact import mask, redact
from app.schemas import UploadPayload


def current_policy(db: Session, repository_id: int) -> tuple[PolicyDocument, Policy | None]:
    """The repository's latest saved policy, or the strict template (version 0) if none is saved."""
    row = db.scalar(select(Policy).where(Policy.repository_id == repository_id)
                    .order_by(Policy.version.desc()).limit(1))
    return (PolicyDocument.model_validate(row.policy_json) if row else templates()[DEFAULT_TEMPLATE]), row


def decision_doc(decision: Decision, scan: Scan, repository: str) -> engine.DecisionDoc:
    return engine.DecisionDoc(
        scan_id=scan.id, repository=repository, commit_sha=scan.commit_sha, policy_name=decision.policy_name,
        policy_version=decision.policy_version, policy_hash=decision.policy_hash, decision=decision.outcome,
        decisive_rule=decision.decisive_rule, decision_reasons=decision.reasons_json,
        counts_by_severity=decision.counts_by_severity, risk_score=decision.risk_score,
        scanner_statuses=decision.scanner_statuses, evaluated_at=decision.evaluated_at,
    )


def _scanner_results(payload: UploadPayload, repo: str) -> tuple[list[engine.ScannerStatus], list]:
    """Per-tool status (ok / failed / missing / invalid) and the normalized findings of the ok ones."""
    statuses, findings = [], []
    for tool in get_args(Tool):
        run = payload.manifest.scanners.get(tool)
        if run is None:
            statuses.append(engine.ScannerStatus(tool=tool, status="missing"))
            continue
        state, detail = run.status, None
        if run.status == "ok" and tool not in payload.results:
            state = "missing"
        elif run.status == "ok":
            try:
                findings += normalize(tool, json.dumps(payload.results[tool]).encode(), repo)
            except ScannerOutputError as exc:
                state, detail = "invalid", str(exc)
        statuses.append(engine.ScannerStatus(tool=tool, status=state, version=run.version,
                                             exit_code=run.exit_code, detail=detail))
    return statuses, findings


def _raw_outputs(payload: UploadPayload) -> dict[str, dict]:
    """Each scanner's stdout and stderr for the raw-output view. stdout is the uploaded JSON serialized the way
    run_scanners.py writes it (so it matches the CI artifact byte for byte), or a failed run's output.
    Secrets are masked like everywhere else, including any secret Gitleaks reported that arrived unmasked."""
    leaks = payload.results.get("gitleaks")
    secrets = [leak["Secret"] for leak in (leaks if isinstance(leaks, list) else [])
               if isinstance(leak, dict) and isinstance(leak.get("Secret"), str) and len(leak["Secret"]) >= 8]

    def clean(text: str | None) -> str | None:
        if not text:
            return text
        for secret in secrets:
            for form in (secret, json.dumps(secret)[1:-1]):  # as printed, and as escaped inside JSON
                text = text.replace(form, mask(secret))
        return redact(text)

    outputs = {}
    for tool in get_args(Tool):
        run = payload.manifest.scanners.get(tool)
        stdout = json.dumps(payload.results[tool], indent=1) if tool in payload.results else run and run.stdout
        outputs[tool] = {"stdout": clean(stdout), "stderr": clean(run and run.stderr)}
    return outputs


def _incomplete(decision: Decision | None) -> bool:
    return decision is None or any(s.get("status") != "ok" for s in decision.scanner_statuses)


def _replay(db: Session, scan: Scan, digest: str) -> tuple[Scan, Decision, int, bool]:
    if scan.payload_sha256 != digest:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Scan {scan.id} already holds complete, different results for this commit and scan type. "
            "Push a new commit to scan again.",
        )
    decision = db.scalar(select(Decision).where(Decision.scan_id == scan.id))
    count = db.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == scan.id))
    return scan, decision, count, False


def ingest(db: Session, repo: Repository, payload: UploadPayload, auth: str = "ci_token",
           run: str | None = None) -> tuple[Scan, Decision, int, bool]:
    """Returns (scan, decision, finding_count, created). Same key + same payload replays the stored result."""
    if payload.repository != repo.full_name:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CI token belongs to a different repository")
    digest = hashlib.sha256(payload.model_dump_json().encode()).hexdigest()
    key = (Scan.repository_id == repo.id, Scan.commit_sha == payload.commit_sha,
           Scan.scan_type == payload.scan_type, Scan.status != "superseded")
    if existing := db.scalar(select(Scan).where(*key)):
        previous = db.scalar(select(Decision).where(Decision.scan_id == existing.id))
        if existing.payload_sha256 == digest or not _incomplete(previous):
            return _replay(db, existing, digest)
        # A CI re-run after a scanner failure: keep the old scan for the record, judge the new results.
        existing.status = "superseded"
        audit(db, None, "scan.superseded", "scan", existing.id, repository=repo.full_name,
              commit_sha=payload.commit_sha, reason="previous results were incomplete")
        db.flush()

    statuses, normalized = _scanner_results(payload, repo.full_name)
    now = datetime.now(UTC)
    scan = Scan(
        repository_id=repo.id, commit_sha=payload.commit_sha, scan_type=payload.scan_type,
        pr_number=payload.pr_number, branch=payload.branch, base_branch=payload.base_branch,
        payload_sha256=digest, status="completed", started_at=now, completed_at=now,
        tool_versions_json={t: {"version": r.version, "image": r.image,
                                **({"rules_sha256": r.rules_sha256} if r.rules_sha256 else {}),
                                **({"duration_s": r.duration_s} if r.duration_s is not None else {})}
                            for t, r in payload.manifest.scanners.items()},
        raw_outputs_json=_raw_outputs(payload),
    )
    db.add(scan)
    try:
        db.flush()
    except IntegrityError:  # a concurrent upload with the same key won the race
        db.rollback()
        return _replay(db, db.scalar(select(Scan).where(*key)), digest)

    fingerprints = [f.fingerprint for f in normalized]
    keys = [f.track_key or f.fingerprint for f in normalized]
    # First seen follows the tracking key, so a finding whose code merely moved keeps its original date.
    first_seen = dict(db.execute(
        select(Finding.track_key, func.min(Finding.first_seen)).join(Scan)
        .where(Scan.repository_id == repo.id, Finding.track_key.in_(keys))
        .group_by(Finding.track_key)
    ).all())
    rows = [
        Finding(
            scan_id=scan.id, fingerprint=f.fingerprint, track_key=f.track_key or f.fingerprint,
            source_tool=f.tool, rule_id=f.rule_id,
            severity=f.severity, original_severity=f.original_severity, confidence=f.confidence,
            file_path=f.file_path, line_start=f.line_start, ecosystem=f.ecosystem, package=f.package,
            package_version=f.package_version, advisory_id=f.advisory_id, fixed_version=f.fixed_version,
            message_redacted=f.message_redacted, remediation=f.remediation, source_ids=f.source_ids,
            reference_url=f.reference_url, snippet=f.snippet.model_dump() if f.snippet else None,
            first_seen=first_seen.get(f.track_key or f.fingerprint, now), last_seen=now,
        )
        for f in normalized
    ]
    db.add_all(rows)
    db.flush()  # finding IDs are needed for decision reasons

    policy, policy_row = current_policy(db, repo.id)
    result = engine.run(engine.EngineInput(
        scan_id=scan.id, repository_id=repo.id, repository=repo.full_name, commit_sha=scan.commit_sha,
        target_branch=payload.base_branch or payload.branch,
        findings=rows, scanner_statuses=statuses,
        exceptions=db.scalars(select(PolicyException).where(
            PolicyException.repository_id == repo.id,
            or_(PolicyException.fingerprint.in_(fingerprints), PolicyException.track_key.in_(keys)))).all(),
        policy=policy, policy_version=policy_row.version if policy_row else 0, evaluated_at=now,
    ))

    excepted = set(result.excepted_finding_ids)
    for row in rows:
        row.status = "excepted" if row.id in excepted else "open"
    decision = Decision(
        scan_id=scan.id, policy_name=result.policy_name, policy_version=result.policy_version,
        policy_hash=result.policy_hash, outcome=result.decision, decisive_rule=result.decisive_rule,
        risk_score=result.risk_score, reasons_json=[r.model_dump(mode="json") for r in result.decision_reasons],
        counts_by_severity=result.counts_by_severity,
        scanner_statuses=[s.model_dump(mode="json") for s in result.scanner_statuses],
        evaluated_at=result.evaluated_at,
    )
    db.add(decision)
    audit(db, None, "scan.ingested", "scan", scan.id, repository=repo.full_name, commit_sha=payload.commit_sha,
          scan_type=payload.scan_type, decision=result.decision, decisive_rule=result.decisive_rule,
          policy=f"{result.policy_name}@v{result.policy_version}", risk_score=result.risk_score,
          findings=len(rows), auth=auth, run=run)
    db.commit()
    return scan, decision, len(rows), True
