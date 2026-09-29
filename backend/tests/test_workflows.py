"""Phase 7/8 API: exceptions (two approvers), audit trail, reports, notifications, superseded scans,
policy versions/validation/summary, retention and system status."""

import csv
import io
import json
from datetime import UTC, datetime, timedelta

import pytest
from conftest import REPO, SAMPLES, auth_headers
from pydantic import SecretStr
from sqlalchemy import func, select

from app import notify
from app.config import settings
from app.models import AuditEvent, Decision, Finding, Scan
from app.policy import templates
from test_github import gh  # noqa: F401  (fixture)

UPLOAD = "/api/scans/results"


def upload(client, ci, body):
    return client.post(UPLOAD, json=body, headers=ci.headers)


@pytest.fixture
def finding_id(client, ci, upload_payload, db):
    """Upload the vulnerable sample and return the ID of the first finding matching a predicate."""

    def find(match) -> int:
        scan_id = upload(client, ci, upload_payload()).json()["scan_id"]
        return next(f.id for f in db.scalars(select(Finding).where(Finding.scan_id == scan_id)) if match(f))

    return find


def in_days(n: int) -> str:
    return (datetime.now(UTC) + timedelta(days=n)).isoformat()


def request_exception(client, finding, user, days=30):
    return client.post(f"/api/findings/{finding}/exceptions", headers=auth_headers(user),
                       json={"reason": "False positive: input is validated upstream", "expires_at": in_days(days)})


def events(db, prefix):
    return [e.event_type for e in db.scalars(select(AuditEvent).where(AuditEvent.event_type.startswith(prefix))
                                             .order_by(AuditEvent.id))]


# --- exceptions -------------------------------------------------------------------


def test_medium_exception_needs_one_approver_and_then_waives_the_finding(client, ci, upload_payload, make_user, finding_id, db):
    lodash = finding_id(lambda f: f.severity == "medium")
    dev, reviewer = make_user(), make_user("reviewer")
    created = request_exception(client, lodash, dev).json()
    assert (created["state"], created["required_approvals"], created["severity"]) == ("pending", 1, "medium")
    approved = client.post(f"/api/exceptions/{created['id']}/approve", headers=auth_headers(reviewer)).json()
    assert (approved["state"], approved["active"], approved["approved_by_name"]) == ("active", True, "reviewer-user")

    d = upload(client, ci, upload_payload(commit_sha="b" * 40)).json()["decision"]
    assert any(r["rule"] == "exceptions" for r in d["decision_reasons"])
    assert events(db, "exception.") == ["exception.requested", "exception.approved"]


def test_high_exception_needs_two_different_approvers(client, ci, upload_payload, make_user, finding_id):
    sqli = finding_id(lambda f: "sql" in f.rule_id)
    dev, r1, r2 = make_user(), make_user("reviewer"), make_user("maintainer")
    exc = request_exception(client, sqli, dev).json()
    assert exc["required_approvals"] == 2
    url = f"/api/exceptions/{exc['id']}/approve"
    first = client.post(url, headers=auth_headers(r1)).json()
    assert (first["state"], first["approvals"], first["active"]) == ("awaiting_second_approval", 1, False)
    assert client.post(url, headers=auth_headers(r1)).status_code == 403  # same person twice
    second = client.post(url, headers=auth_headers(r2)).json()
    assert (second["state"], second["approvals"], second["second_approver_name"]) == ("active", 2, "maintainer-user")


def test_exception_permissions_and_validation(client, ci, upload_payload, make_user, finding_id):
    fid = finding_id(lambda f: f.severity == "medium")
    requester, other_dev = make_user("reviewer"), make_user()
    exc = request_exception(client, fid, requester).json()
    url = f"/api/exceptions/{exc['id']}"
    assert client.post(f"{url}/approve", headers=auth_headers(requester)).status_code == 403  # own request
    assert client.post(f"{url}/approve", headers=auth_headers(other_dev)).status_code == 403  # developer
    assert client.post(f"{url}/revoke", headers=auth_headers(other_dev)).status_code == 403
    assert request_exception(client, fid, other_dev).status_code == 409  # one open exception per finding
    assert request_exception(client, fid, other_dev, days=91).status_code == 422
    r = client.post(f"/api/findings/{fid}/exceptions", headers=auth_headers(other_dev),
                    json={"reason": "short", "expires_at": in_days(5)})
    assert r.status_code == 422
    assert client.post(f"{url}/revoke", headers=auth_headers(requester)).json()["state"] == "revoked"


def test_expired_exception_stops_applying_and_shows_in_expired_tab(client, ci, upload_payload, make_user, finding_id, db):
    fid = finding_id(lambda f: f.severity == "medium")
    exc = request_exception(client, fid, make_user()).json()
    client.post(f"/api/exceptions/{exc['id']}/approve", headers=auth_headers(make_user("reviewer")))
    from app.models import PolicyException

    db.get(PolicyException, exc["id"]).expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.flush()
    d = upload(client, ci, upload_payload(commit_sha="c" * 40)).json()["decision"]
    assert not any(r["rule"] == "exceptions" for r in d["decision_reasons"])
    listed = client.get("/api/exceptions?state=expired", headers=auth_headers(make_user())).json()
    assert [e["id"] for e in listed["items"]] == [exc["id"]]
    assert client.get("/api/exceptions?state=active", headers=auth_headers(make_user())).json()["total"] == 0


def test_database_rejects_approval_without_second_approver(db, ci, make_user):
    from sqlalchemy.exc import IntegrityError

    from app.models import PolicyException

    db.add(PolicyException(fingerprint="f" * 64, repository_id=ci.repo.id, reason="x" * 10,
                           requested_by=make_user().id, approved_by=make_user("reviewer").id, status="approved",
                           required_approvals=2, expires_at=datetime.now(UTC) + timedelta(days=1)))
    with pytest.raises(IntegrityError, match="approved_has_enough_approvers"):
        db.flush()


# --- audit trail ------------------------------------------------------------------


def test_audit_trail_is_reviewer_only_filterable_and_named(client, ci, upload_payload, make_user):
    maintainer = make_user("maintainer")
    client.put(f"/api/repositories/{ci.repo.id}/policy", headers=auth_headers(maintainer),
               json=templates()["permissive"].model_dump(mode="json"))
    upload(client, ci, upload_payload())
    assert client.get("/api/audit-events", headers=auth_headers(make_user())).status_code == 403
    everything = client.get("/api/audit-events", headers=auth_headers(make_user("reviewer"))).json()
    types = [e["event_type"] for e in everything["items"]]
    assert types[:2] == ["scan.ingested", "policy.updated"]  # newest first
    policy_events = client.get("/api/audit-events?event_type=policy.", headers=auth_headers(maintainer)).json()
    assert [(e["event_type"], e["actor_name"]) for e in policy_events["items"]] == [("policy.updated", "maintainer-user")]


# --- reports ----------------------------------------------------------------------


def test_reports_in_json_csv_and_pdf_with_secrets_redacted(client, ci, upload_payload, make_user, db):
    secret = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())[0]["Secret"]
    scan_id = upload(client, ci, upload_payload()).json()["scan_id"]
    headers = auth_headers(make_user())

    as_json = client.get(f"/api/scans/{scan_id}/report?format=json", headers=headers)
    body = as_json.json()
    assert (body["decision"]["decision"], len(body["findings"]), body["scan"]["tool_versions"]["semgrep"]["version"]) \
        == ("BLOCK", 9, "1.177.0")
    assert as_json.headers["content-disposition"] == f'attachment; filename="commitshield-scan-{scan_id}.json"'

    as_csv = client.get(f"/api/scans/{scan_id}/report?format=csv", headers=headers)
    rows = list(csv.DictReader(io.StringIO(as_csv.content.decode("utf-8-sig"))))
    assert len(rows) == 9 and rows[0]["severity"] == "critical"

    as_pdf = client.get(f"/api/scans/{scan_id}/report?format=pdf", headers=headers)
    assert as_pdf.headers["content-type"] == "application/pdf" and as_pdf.content.startswith(b"%PDF")

    for r in (as_json, as_csv, as_pdf):
        assert secret.encode() not in r.content
    assert events(db, "report.") == ["report.exported"] * 3
    assert client.get("/api/scans/999999/report", headers=headers).status_code == 404


def test_csv_neutralises_formula_injection():
    from app.reports import _csv_safe

    assert [_csv_safe(v) for v in ("=HYPERLINK(1)", "+1", "-2", "@x", "safe", None)] == \
        ["'=HYPERLINK(1)", "'+1", "'-2", "'@x", "safe", ""]


# --- notifications ----------------------------------------------------------------


def test_block_posts_one_pr_comment_and_a_pass_resolves_it(client, ci, upload_payload, gh):  # noqa: F811
    r = upload(client, ci, upload_payload())
    assert r.json()["notifications"]["pr_comment"] == "sent"
    [posted] = gh.made("POST", "/issues/1/comments")
    assert posted.body["body"].startswith(notify.MARKER) and "### CommitShield: BLOCK" in posted.body["body"]
    secret = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())[0]["Secret"]
    assert secret not in posted.body["body"] and "ghp_" not in posted.body["body"]  # no finding text at all
    [token_call] = [c for c in gh.made("POST", "/access_tokens") if "pull_requests" in c.body["permissions"]]
    assert token_call.body["permissions"] == {"checks": "write", "pull_requests": "write"}

    # Next push passes: our existing comment is edited to "resolved" instead of posting a new one.
    gh.comments = [{"id": 555, "body": posted.body["body"], "performed_via_github_app": {"id": 12345}},
                   {"id": 556, "body": notify.MARKER + " spoofed by a user", "performed_via_github_app": None}]
    upload(client, ci, upload_payload("baseline", commit_sha="b" * 40))
    [patched] = gh.made("PATCH", "/issues/comments/")
    assert patched.path.endswith("/555") and "resolved" in patched.body["body"]
    assert len(gh.made("POST", "/issues/1/comments")) == 1


def test_slack_is_flagged_off_by_default_and_never_sends_finding_text(client, ci, upload_payload, monkeypatch, db):
    sent = []
    monkeypatch.setattr(notify, "_post_json", lambda url, payload: sent.append(payload))
    assert upload(client, ci, upload_payload()).json()["notifications"]["slack"] == "skipped"
    monkeypatch.setattr(settings, "slack_notifications", True)
    monkeypatch.setattr(settings, "slack_webhook_url", SecretStr("https://hooks.slack.com/services/T/B/X"))
    assert upload(client, ci, upload_payload(commit_sha="b" * 40)).json()["notifications"]["slack"] == "sent"
    [message] = sent
    assert "BLOCK" in message["text"] and "secret (1)" in message["text"] and "ghp_" not in message["text"]
    assert events(db, "notification.") == ["notification.slack"]


# --- re-runs after scanner failures -------------------------------------------------


def test_rerun_after_scanner_failure_supersedes_the_incomplete_scan(client, ci, upload_payload, db):
    broken = upload_payload()
    del broken["results"]["osv-scanner"]
    first = upload(client, ci, broken).json()
    assert first["decision"]["decisive_rule"] == "scanner.completeness"
    second = upload(client, ci, upload_payload())
    assert second.status_code == 201 and second.json()["scan_id"] != first["scan_id"]
    assert db.get(Scan, first["scan_id"]).status == "superseded"
    assert events(db, "scan.superseded") == ["scan.superseded"]
    # A complete scan still can't be replaced with different results.
    assert upload(client, ci, upload_payload("baseline")).status_code == 409


# --- policy versions, validation, summary -------------------------------------------


def test_policy_versions_validate_and_summary(client, ci, make_user):
    maintainer = auth_headers(make_user("maintainer"))
    yaml_headers = maintainer | {"Content-Type": "application/yaml"}
    from app.policy import POLICIES_DIR

    permissive = (POLICIES_DIR / "permissive.yml").read_text()
    ok = client.post("/api/policies/validate", content=permissive, headers=yaml_headers).json()
    assert ok["valid"] and len(ok["policy_hash"]) == 64
    bad = client.post("/api/policies/validate", content="name: x\nactions: [", headers=yaml_headers).json()
    assert not bad["valid"] and "line" in bad["errors"][0]["msg"]
    wrong = client.post("/api/policies/validate", content=permissive.replace("BLOCK", "MAYBE"),
                        headers=yaml_headers).json()
    assert not wrong["valid"] and wrong["errors"][0]["loc"][:2] == ["body", "actions"]

    client.put(f"/api/repositories/{ci.repo.id}/policy", content=permissive, headers=yaml_headers)
    versions = client.get(f"/api/repositories/{ci.repo.id}/policy/versions", headers=maintainer).json()
    assert [(v["version"], v["name"]) for v in versions] == [(1, "permissive"), (0, "strict")]
    assert versions[0]["created_by_name"] == "maintainer-user" and versions[0]["policy_yaml"].startswith("name:")

    summary = client.get(f"/api/repositories/{ci.repo.id}/policy/summary", headers=auth_headers(make_user())).json()
    assert (summary["name"], summary["version"], summary["fail_open"]) == ("permissive", 1, True)
    assert summary["actions"]["secret"] == {"protected": "BLOCK", "other": "WARN"}
    assert client.get(f"/api/repositories/{ci.repo.id}/policy/versions",
                      headers=auth_headers(make_user())).status_code == 403


# --- retention & system -------------------------------------------------------------


def test_retention_settings_and_purge_keep_latest_and_audit(client, ci, upload_payload, make_user, db):
    admin = auth_headers(make_user("admin"))
    old = upload(client, ci, upload_payload()).json()["scan_id"]
    upload(client, ci, upload_payload("baseline", commit_sha="b" * 40))
    db.get(Scan, old).started_at = datetime.now(UTC) - timedelta(days=40)
    db.flush()

    assert client.patch(f"/api/repositories/{ci.repo.id}/settings", json={"retention_days": 30},
                        headers=auth_headers(make_user())).status_code == 403
    repo = client.patch(f"/api/repositories/{ci.repo.id}/settings", json={"retention_days": 30}, headers=admin).json()
    assert repo["retention_days"] == 30
    assert client.patch(f"/api/repositories/{ci.repo.id}/settings", json={"retention_days": 3},
                        headers=admin).status_code == 422

    result = client.post("/api/system/retention/run", headers=admin).json()
    assert result == {"scans_deleted": 1, "findings_deleted": 9}
    assert db.scalar(select(func.count()).select_from(Scan)) == 1
    assert db.scalar(select(func.count()).select_from(Decision)) == 1
    assert events(db, "retention.") == ["retention.purged"]
    assert "scan.ingested" in events(db, "scan.")  # audit history is never purged


def test_system_status_reports_integrations_and_scanner_versions(client, ci, upload_payload, make_user):
    upload(client, ci, upload_payload())
    status = client.get("/api/system/status", headers=auth_headers(make_user())).json()
    assert status["database"] == "ok" and status["github_app_configured"] is False
    assert {s["tool"]: s["version"] for s in status["scanners"]} == {
        "semgrep": "1.177.0", "gitleaks": "8.30.1", "osv-scanner": "2.6.0"}


# --- finding detail: snippet + reference link -----------------------------------------


def test_finding_detail_has_masked_snippet_reference_link_and_exception(client, ci, upload_payload, make_user):
    body = upload_payload()
    secret = body["results"]["gitleaks"][0]["Secret"]
    body["results"]["gitleaks"][0]["CommitShieldContext"] = {"start": 1, "lines": ["# config", f'TOKEN = "{secret}"']}
    body["results"]["semgrep"]["results"][0]["extra"]["commitshield_context"] = {"start": 19, "lines": ["x = 1"]}
    scan_id = upload(client, ci, body).json()["scan_id"]
    headers = auth_headers(make_user())
    items = client.get(f"/api/scans/{scan_id}/findings?page_size=50", headers=headers).json()["items"]
    leak = next(f for f in items if f["source_tool"] == "gitleaks")
    detail = client.get(f"/api/findings/{leak['id']}", headers=headers).json()
    assert detail["snippet"] == {"start": 1, "lines": ["# config", 'TOKEN = "ghp_****"']}
    assert detail["reference_url"].startswith("https://github.com/gitleaks/")
    pyyaml = next(f for f in items if f["package"] == "pyyaml")
    assert client.get(f"/api/findings/{pyyaml['id']}", headers=headers).json()["reference_url"] == \
        "https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4"
    assert detail["exception"] is None
    request_exception(client, leak["id"], make_user())
    assert client.get(f"/api/findings/{leak['id']}", headers=headers).json()["exception"]["state"] == "pending"
    assert REPO == detail["repository"]
