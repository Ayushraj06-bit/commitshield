"""Notifications on decisions: a PR comment on BLOCK, and Slack behind a flag.
Only decisions, rule names, counts and links are sent, never finding messages or code, so no secret
content can leak even if redaction missed something."""

import json
import logging
import urllib.error
import urllib.request

from sqlalchemy.orm import Session

from app import github
from app.audit import audit
from app.checks import _installation, dashboard_url
from app.config import settings
from app.engine import DecisionDoc
from app.models import Repository, Scan

log = logging.getLogger("commitshield.notify")

MARKER = "<!-- commitshield-decision -->"
COMMENT_PERMISSIONS = {"checks": "write", "pull_requests": "write"}


def comment_body(doc: DecisionDoc) -> str:
    if doc.decision != "BLOCK":
        return (f"{MARKER}\n### CommitShield: {doc.decision}\n\nThe issues that blocked this pull request are "
                f"resolved as of `{doc.commit_sha[:7]}` (scan #{doc.scan_id}). "
                f"[Details]({dashboard_url(doc.scan_id)})")
    rows = [f"| `{r.rule}` | {r.effect} | {len(r.finding_ids)} |"
            for r in doc.decision_reasons if r.effect in ("BLOCK", "WARN")]
    return "\n".join([
        MARKER,
        "### CommitShield: BLOCK",
        "",
        f"This pull request is blocked by policy `{doc.policy_name}` v{doc.policy_version} "
        f"(decided by `{doc.decisive_rule}`) at `{doc.commit_sha[:7]}`.",
        "",
        "| Rule | Effect | Findings |",
        "|---|---|---|",
        *rows,
        "",
        f"Risk score **{doc.risk_score}**. The **CommitShield** check lists every finding with its location; "
        f"[open scan #{doc.scan_id} in the dashboard]({dashboard_url(doc.scan_id)}).",
    ])


def pr_comment(db: Session, repo: Repository, scan: Scan, doc: DecisionDoc) -> str:
    """Create or update ONE CommitShield comment per PR: posted on BLOCK, marked resolved on a later pass."""
    if not (settings.pr_comments and github.configured() and scan.pr_number):
        return "skipped"
    try:
        installation = _installation(db, repo)
        if installation is None:
            return "not_installed"
        token = github.installation_token(installation, repo.github_repo_id, COMMENT_PERMISSIONS)
        comments = github.request("GET", f"/repos/{repo.full_name}/issues/{scan.pr_number}/comments?per_page=100",
                                  token) or []
        ours = next((c for c in comments if str(c.get("body", "")).startswith(MARKER)
                     and str((c.get("performed_via_github_app") or {}).get("id")) == settings.github_app_id), None)
        if doc.decision != "BLOCK" and ours is None:
            return "skipped"  # nothing to resolve
        body = {"body": comment_body(doc)}
        if ours:
            github.request("PATCH", f"/repos/{repo.full_name}/issues/comments/{ours['id']}", token, body)
        else:
            github.request("POST", f"/repos/{repo.full_name}/issues/{scan.pr_number}/comments", token, body)
    except github.GitHubError as exc:
        log.warning("PR comment for scan %s failed: %s", scan.id, exc)
        return "failed"
    audit(db, None, "notification.pr_comment", "scan", scan.id, pr_number=scan.pr_number, decision=doc.decision,
          updated=ours is not None)
    return "sent"


def slack_message(doc: DecisionDoc, scan: Scan) -> dict:
    target = f"PR #{scan.pr_number}" if scan.pr_number else f"`{scan.branch}`"
    rules = ", ".join(f"{r.rule} ({len(r.finding_ids)})" for r in doc.decision_reasons if r.effect == "BLOCK")
    return {"text": f":no_entry: CommitShield BLOCK on {doc.repository} {target} at {doc.commit_sha[:7]}: "
                    f"{rules or 'blocked'}. Risk {doc.risk_score}. "
                    f"<{dashboard_url(doc.scan_id)}|Open scan #{doc.scan_id}>"}


def _post_json(url: str, payload: dict) -> None:
    """The only network call for Slack (tests replace it)."""
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10):
        pass


def slack(db: Session, scan: Scan, doc: DecisionDoc) -> str:
    url = settings.slack_webhook_url.get_secret_value()
    if not (settings.slack_notifications and url and doc.decision == "BLOCK"):
        return "skipped"
    if not url.startswith("https://hooks.slack.com/"):
        log.warning("SLACK_WEBHOOK_URL is not a hooks.slack.com URL; not sending")
        return "failed"
    try:
        _post_json(url, slack_message(doc, scan))
    except (urllib.error.URLError, OSError) as exc:
        log.warning("Slack notification for scan %s failed: %s", scan.id, exc)
        return "failed"
    audit(db, None, "notification.slack", "scan", scan.id, decision=doc.decision)
    return "sent"


def after_decision(db: Session, repo: Repository, scan: Scan, doc: DecisionDoc, created: bool) -> dict[str, str]:
    result = {"pr_comment": pr_comment(db, repo, scan, doc),
              "slack": slack(db, scan, doc) if created else "skipped"}  # Slack isn't idempotent: new scans only
    db.commit()
    return result
