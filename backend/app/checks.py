"""The "CommitShield" check run. Queued when a PR opens (so merging is blocked until results arrive),
completed with the decision when CI uploads. Publishing failures never fail an upload."""

import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import github
from app.audit import audit
from app.config import settings
from app.engine import DecisionDoc
from app.ingest import decision_doc
from app.models import Decision, Finding, Repository, Scan
from app.normalize.schema import Severity
from app.queries import SEVERITY_SORT
from app.redact import redact

log = logging.getLogger("commitshield.checks")

CHECK_NAME = "CommitShield"
CONCLUSION = {"PASS": "success", "WARN": "neutral", "BLOCK": "failure"}  # neutral passes branch protection
ANNOTATION_LEVEL = {"BLOCK": "failure", "WARN": "warning"}
MAX_ANNOTATIONS = 50  # GitHub's per-request limit
TOP_FINDINGS = 5


def _cell(text: str, limit: int = 160) -> str:
    text = redact(str(text)).replace("|", "\\|").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _location(f: Finding) -> str:
    if f.package:
        return f"{f.package} {f.package_version}"
    return f"{f.file_path}:{f.line_start}" if f.line_start else str(f.file_path)


def dashboard_url(scan_id: int) -> str:
    return f"{settings.frontend_url.rstrip('/')}/scans/{scan_id}"


def completed_fields(doc: DecisionDoc, findings: list[Finding]) -> dict:
    """Check run body. `findings` must be ordered worst-first. All text is redacted again here."""
    open_findings = [f for f in findings if f.status == "open"]
    counts = doc.counts_by_severity
    lines = [
        f"## {doc.decision}" + (f" (decided by `{doc.decisive_rule}`)" if doc.decisive_rule else ""),
        "",
        f"Policy `{doc.policy_name}` v{doc.policy_version} (`{doc.policy_hash[:12]}`), "
        f"risk score **{doc.risk_score}**, scan #{doc.scan_id} of `{doc.commit_sha[:7]}`.",
        "",
        "| " + " | ".join(s.value.capitalize() for s in Severity) + " |",
        "|" + "---:|" * len(Severity),
        "| " + " | ".join(str(counts.get(s.value, 0)) for s in Severity) + " |",
        "",
        "### Matched policy rules",
        "| Effect | Rule | Why |",
        "|---|---|---|",
        *(f"| {r.effect} | `{r.rule}` | {_cell(r.explanation, 400)} |" for r in doc.decision_reasons),
        "",
        f"### Top {min(TOP_FINDINGS, len(open_findings))} of {len(open_findings)} open findings",
    ]
    if open_findings:
        lines += ["| Severity | Tool | Rule | Location | Message |", "|---|---|---|---|---|"]
        lines += [f"| {f.severity} | {f.source_tool} | `{_cell(f.rule_id, 80)}` | `{_cell(_location(f), 80)}` "
                  f"| {_cell(f.message_redacted)} |" for f in open_findings[:TOP_FINDINGS]]
    else:
        lines.append("None.")
    lines += ["", f"[Open scan #{doc.scan_id} in the CommitShield dashboard]({dashboard_url(doc.scan_id)})"]

    effect_of = {i: r.effect for r in doc.decision_reasons for i in r.finding_ids}
    annotations = [
        {"path": f.file_path, "start_line": f.line_start, "end_line": f.line_start,
         "annotation_level": ANNOTATION_LEVEL.get(effect_of.get(f.id), "notice"),
         "title": _cell(f"{f.severity}: {f.rule_id}", 255), "message": _cell(f.message_redacted, 1000)}
        for f in open_findings if f.file_path and f.line_start
    ][:MAX_ANNOTATIONS]
    return {
        "status": "completed",
        "conclusion": CONCLUSION[doc.decision],
        "completed_at": datetime.now(UTC).isoformat(),
        "external_id": str(doc.scan_id),
        "details_url": dashboard_url(doc.scan_id),
        "output": {"title": f"{doc.decision}: risk {doc.risk_score}, {len(open_findings)} open findings",
                   "summary": "\n".join(lines)[:65000], "annotations": annotations},
    }


QUEUED_FIELDS = {
    "status": "queued",
    "output": {
        "title": "Waiting for CommitShield scan results",
        "summary": "This check completes when the **CommitShield CI** workflow uploads scan results. "
                   "Until then the pull request cannot merge (fail closed). If it stays queued, open the "
                   "workflow run for this commit and check the `decide` job.",
    },
}


def _installation(db: Session, repo: Repository) -> int | None:
    if repo.installation_id is None and (found := github.find_installation(repo.full_name)):
        repo.installation_id = found
        db.flush()  # caller commits
    return repo.installation_id


def publish_decision(db: Session, repo: Repository, scan: Scan, decision: Decision) -> str:
    """Create or complete the CommitShield check for the scanned commit.
    Returns published | not_configured | not_installed | failed."""
    if not github.configured():
        return "not_configured"
    try:
        installation = _installation(db, repo)
        if installation is None:
            return "not_installed"
        token = github.installation_token(installation, repo.github_repo_id)
        findings = db.scalars(select(Finding).where(Finding.scan_id == scan.id)
                              .order_by(SEVERITY_SORT, Finding.id)).all()
        fields = completed_fields(decision_doc(decision, scan, repo.full_name), findings)
        existing = github.latest_check_run(repo.full_name, token, scan.commit_sha, CHECK_NAME)
        if existing:
            run = github.update_check_run(repo.full_name, token, existing["id"], fields)
        else:
            run = github.create_check_run(repo.full_name, token,
                                          {"name": CHECK_NAME, "head_sha": scan.commit_sha, **fields})
    except github.GitHubError as exc:
        log.warning("publishing check run for scan %s failed: %s", scan.id, exc)
        return "failed"
    audit(db, None, "check_run.published", "scan", scan.id, check_run_id=run["id"], conclusion=fields["conclusion"])
    db.commit()
    return "published"


def queue_check(db: Session, repo: Repository, head_sha: str) -> bool:
    """Put a queued CommitShield check on a new PR head unless one exists. Raises GitHubError."""
    installation = _installation(db, repo)
    if installation is None:
        return False
    token = github.installation_token(installation, repo.github_repo_id)
    if github.latest_check_run(repo.full_name, token, head_sha, CHECK_NAME):
        return False  # never reset a finished check (also makes replayed webhooks harmless)
    run = github.create_check_run(repo.full_name, token, {"name": CHECK_NAME, "head_sha": head_sha, **QUEUED_FIELDS})
    audit(db, None, "check_run.queued", "repository", repo.id, check_run_id=run["id"], head_sha=head_sha)
    return True

