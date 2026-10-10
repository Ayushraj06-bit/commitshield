"""Sessions, role checks, policy versioning, read routes, dashboard and GitHub OAuth."""

import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from conftest import REPO, auth_headers
from sqlalchemy import select

from app.auth import ISSUER
from app.config import settings
from app.models import AuditEvent, User
from app.policy import POLICIES_DIR as POLICIES
from app.policy import templates
from app.routes import auth as auth_routes


def audit_events(db, event_type):
    return db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type)).all()


# --- sessions -----------------------------------------------------------------


@pytest.mark.parametrize("path", ["/api/repositories", "/api/dashboard/summary", "/api/scans/1",
                                  "/api/scans/1/findings", "/api/findings/1", "/api/auth/me", "/api/users"])
def test_routes_require_login(client, path):
    assert client.get(path).status_code == 401


def test_bad_sessions_rejected(client, make_user):
    user = make_user()
    secret = settings.jwt_secret.get_secret_value()
    now = datetime.now(UTC)
    expired = jwt.encode({"sub": str(user.id), "iss": ISSUER, "iat": now - timedelta(hours=9),
                          "exp": now - timedelta(hours=1)}, secret, algorithm="HS256")
    forged = jwt.encode({"sub": str(user.id), "iss": ISSUER, "iat": now, "exp": now + timedelta(hours=1)},
                        "x" * 40, algorithm="HS256")
    for token in ("garbage", expired, forged):
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert client.get("/api/auth/me", headers=auth_headers(user)).json()["id"] == user.id


# --- roles & policy -----------------------------------------------------------


def test_policy_is_maintainer_only(client, ci, make_user):
    url = f"/api/repositories/{ci.repo.id}/policy"
    for role in ("developer", "reviewer"):
        headers = auth_headers(make_user(role))
        assert client.get(url, headers=headers).status_code == 403
        assert client.put(url, json={}, headers=headers).status_code == 403
    for role in ("maintainer", "admin"):
        assert client.get(url, headers=auth_headers(make_user(role))).status_code == 200


def strict() -> dict:
    return templates()["strict"].model_dump(mode="json")


def test_policy_put_creates_audited_versions(client, ci, make_user, db):
    url = f"/api/repositories/{ci.repo.id}/policy"
    headers = auth_headers(make_user("maintainer"))
    default = client.get(url, headers=headers).json()
    assert (default["version"], default["is_default"], default["policy"]["name"]) == (0, True, "strict")
    assert default["policy_hash"] == templates()["strict"].sha256()
    assert default["policy_yaml"].startswith("name: strict")

    changed = strict() | {"name": "strict-low-warns"}
    changed["actions"]["low"] = {"protected": "WARN", "other": "WARN"}
    v1 = client.put(url, json=changed, headers=headers).json()
    assert (v1["version"], v1["is_default"], v1["policy"]["actions"]["low"]["other"]) == (1, False, "WARN")
    assert v1["policy_hash"] != default["policy_hash"]
    again = client.put(url, json=changed, headers=headers).json()
    assert again["version"] == 1  # unchanged policy -> no new version
    [event] = audit_events(db, "policy.updated")
    assert event.metadata_redacted["policy_hash"] == v1["policy_hash"]


def test_policy_put_accepts_yaml_and_hash_ignores_formatting(client, ci, make_user):
    url = f"/api/repositories/{ci.repo.id}/policy"
    headers = auth_headers(make_user("maintainer")) | {"Content-Type": "application/yaml"}
    permissive_file = (POLICIES / "permissive.yml").read_text()
    saved = client.put(url, content=permissive_file, headers=headers).json()
    assert (saved["version"], saved["policy"]["name"]) == (1, "permissive")
    assert saved["policy_hash"] == templates()["permissive"].sha256()
    # Same policy, different YAML text (no comments, re-serialized): same hash, so no new version.
    same = client.put(url, content=saved["policy_yaml"], headers=headers).json()
    assert (same["version"], same["policy_hash"]) == (1, saved["policy_hash"])


@pytest.mark.parametrize("content_type, body", [
    ("application/json", json.dumps(strict() | {"surprise": 1})),
    ("application/json", json.dumps(strict() | {"unknown_severity_as": "unknown"})),
    ("application/json", json.dumps(strict() | {"required_scanners": ["trivy"]})),
    ("application/json", json.dumps(strict() | {"risk_weights": {"critical": -1}})),
    ("application/json", json.dumps({**strict(), "actions": {**strict()["actions"], "high": {"protected": "MAYBE", "other": "WARN"}}})),
    ("application/json", "{not json"),
    ("application/yaml", "name: [unclosed"),
    ("application/yaml", "a: &x [1]\nb: *x\n"),  # aliases are rejected
])
def test_invalid_policy_rejected(client, ci, make_user, content_type, body):
    r = client.put(f"/api/repositories/{ci.repo.id}/policy", content=body,
                   headers=auth_headers(make_user("maintainer")) | {"Content-Type": content_type})
    assert r.status_code == 422, r.text


def test_policy_change_applies_to_next_upload(client, ci, make_user, upload_payload):
    client.put(f"/api/repositories/{ci.repo.id}/policy", headers=auth_headers(make_user("maintainer")),
               json=templates()["permissive"].model_dump(mode="json"))
    # Unprotected target branch: permissive only warns, even for the secret.
    data = client.post("/api/scans/results", json=upload_payload(base_branch="develop"), headers=ci.headers).json()
    d = data["decision"]
    assert (d["decision"], d["policy_name"], d["policy_version"]) == ("WARN", "permissive", 1)


def test_policy_templates_listed(client, make_user):
    listed = client.get("/api/policies/templates", headers=auth_headers(make_user())).json()
    assert {t["name"] for t in listed} == {"strict", "permissive"}


def test_admin_only_actions(client, ci, make_user, upload_payload, db):
    dev = auth_headers(make_user())
    target = make_user()
    assert client.get("/api/users", headers=dev).status_code == 403
    assert client.patch(f"/api/users/{target.id}/role", json={"role": "admin"}, headers=dev).status_code == 403
    assert client.post(f"/api/repositories/{ci.repo.id}/ci-token", headers=dev).status_code == 403
    assert client.post("/api/repositories", json={"github_repo_id": 9, "full_name": "a/b"}, headers=dev).status_code == 403

    admin_user = make_user("admin")
    admin = auth_headers(admin_user)
    r = client.patch(f"/api/users/{target.id}/role", json={"role": "maintainer"}, headers=admin)
    assert r.json()["role"] == "maintainer"
    assert audit_events(db, "user.role_changed")[0].metadata_redacted == {"previous": "developer", "role": "maintainer"}
    assert client.patch(f"/api/users/{admin_user.id}/role", json={"role": "developer"}, headers=admin).status_code == 400

    created = client.post("/api/repositories", json={"github_repo_id": 9, "full_name": "acme/new"}, headers=admin)
    assert created.status_code == 201 and created.json()["has_ci_token"] is False
    assert client.post("/api/repositories", json={"github_repo_id": 9, "full_name": "acme/new"},
                       headers=admin).status_code == 409

    rotated = client.post(f"/api/repositories/{ci.repo.id}/ci-token", headers=admin)
    new_token = rotated.json()["token"]
    assert new_token.startswith("cst_") and rotated.headers["cache-control"] == "no-store"
    assert client.post("/api/scans/results", json=upload_payload(), headers=ci.headers).status_code == 401  # old
    assert client.post("/api/scans/results", json=upload_payload(),
                       headers={"Authorization": f"Bearer {new_token}"}).status_code == 201
    assert new_token not in str([e.metadata_redacted for e in audit_events(db, "repository.ci_token_rotated")])


# --- read routes --------------------------------------------------------------


def test_scan_findings_and_finding_detail(client, ci, make_user, upload_payload):
    headers = auth_headers(make_user())
    scan_id = client.post("/api/scans/results", json=upload_payload(), headers=ci.headers).json()["scan_id"]

    scan = client.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert (scan["repository"], scan["outcome"], scan["finding_count"]) == (REPO, "BLOCK", 9)
    assert scan["decision"]["counts_by_severity"]["critical"] == 2
    assert scan["decision"]["decision"] == "BLOCK"
    assert scan["tool_versions"]["osv-scanner"]["version"] == "2.6.0"

    def findings(query=""):
        return client.get(f"/api/scans/{scan_id}/findings{query}", headers=headers).json()

    everything = findings()
    assert everything["total"] == 9 and everything["items"][0]["severity"] == "critical"  # worst first
    assert findings("?severity=critical")["total"] == 2
    assert findings("?severity=critical&severity=high")["total"] == 7
    assert findings("?tool=semgrep")["total"] == 3
    assert findings("?file=app.py")["total"] == 2
    assert findings("?status=excepted")["total"] == 0
    page2 = findings("?page=2&page_size=4")
    assert (len(page2["items"]), page2["page"]) == (4, 2)
    assert client.get(f"/api/scans/{scan_id}/findings?page_size=500", headers=headers).status_code == 422

    pyyaml = next(f for f in everything["items"] if f["package"] == "pyyaml")
    detail = client.get(f"/api/findings/{pyyaml['id']}", headers=headers).json()
    assert detail["remediation"] == "Upgrade pyyaml to 5.4 or later."
    assert "CVE-2020-14343" in detail["source_ids"]
    assert detail["first_seen"] and detail["last_seen"] and detail["repository"] == REPO

    assert client.get("/api/scans/999999", headers=headers).status_code == 404
    assert client.get("/api/findings/999999", headers=headers).status_code == 404


def test_repositories_and_scan_history(client, ci, make_user, upload_payload):
    headers = auth_headers(make_user())
    client.post("/api/scans/results", json=upload_payload(), headers=ci.headers)
    latest = client.post("/api/scans/results", headers=ci.headers,
                         json=upload_payload("baseline", commit_sha="c" * 40)).json()

    [repo] = client.get("/api/repositories", headers=headers).json()["items"]
    assert (repo["full_name"], repo["has_ci_token"]) == (REPO, True)
    assert (repo["latest_scan_id"], repo["latest_outcome"]) == (latest["scan_id"], "PASS")

    single = client.get(f"/api/repositories/{ci.repo.id}", headers=headers).json()
    assert (single["full_name"], single["latest_outcome"]) == (REPO, "PASS")
    assert client.get("/api/repositories/999999", headers=headers).status_code == 404

    scans = client.get(f"/api/repositories/{ci.repo.id}/scans", headers=headers).json()
    assert scans["total"] == 2 and [s["outcome"] for s in scans["items"]] == ["PASS", "BLOCK"]  # newest first


def test_dashboard_summary(client, ci, make_user, upload_payload):
    headers = auth_headers(make_user())
    client.post("/api/scans/results", json=upload_payload(), headers=ci.headers)
    client.post("/api/scans/results", json=upload_payload("baseline", commit_sha="c" * 40), headers=ci.headers)

    summary = client.get("/api/dashboard/summary", headers=headers).json()
    assert summary["totals"]["scans"] == 2 and summary["totals"]["repositories"] == 1
    totals = summary["totals"]
    assert totals["open_findings"] == totals["open_criticals"] == 0  # latest scan is the clean baseline
    assert totals["blocked_prs"] == 0 and totals["pass_rate_30d"] == 0.5  # PR #1's latest scan passed
    assert [s["outcome"] for s in summary["recent_scans"]] == ["PASS", "BLOCK"]
    assert summary["recent_scans"][0]["repository"] == REPO
    assert summary["outcomes_30d"] == {"PASS": 1, "WARN": 0, "BLOCK": 1}
    assert summary["outcome_ratio_30d"]["BLOCK"] == 0.5
    assert len(summary["severity_trend"]) == 30
    assert summary["severity_trend"][-1]["counts"]["critical"] == 2  # today
    assert summary["top_risky_repos"][0]["full_name"] == REPO


def test_severity_trend_counts_every_finding_row(client, ci, make_user, upload_payload, db):
    """The trend equals a direct count of finding rows per day and severity (excepted findings included)."""
    from sqlalchemy import func, select

    from app.models import Finding, Scan

    headers = auth_headers(make_user())
    for i, variant in enumerate(["vulnerable-demo", "baseline", "vulnerable-demo"]):
        client.post("/api/scans/results", json=upload_payload(variant, commit_sha=f"{i + 1:040x}"), headers=ci.headers)
    fid = db.scalar(select(Finding.id).where(Finding.severity == "medium").limit(1))
    db.execute(Finding.__table__.update().where(Finding.id == fid).values(status="excepted"))
    expected = {sev: n for sev, n in db.execute(select(Finding.severity, func.count()).join(Scan)
                                                .where(Scan.status != "superseded").group_by(Finding.severity))}
    today = client.get("/api/dashboard/summary", headers=headers).json()["severity_trend"][-1]["counts"]
    assert {k: v for k, v in today.items() if v} == expected


def test_dashboard_summary_is_cached_until_a_new_scan_arrives(client, ci, make_user, upload_payload, engine):
    from sqlalchemy import event

    headers = auth_headers(make_user())
    client.post("/api/scans/results", json=upload_payload(), headers=ci.headers)
    first = client.get("/api/dashboard/summary", headers=headers).json()
    statements = []
    def listener(*args):
        statements.append(args[2])

    event.listen(engine, "before_cursor_execute", listener)
    try:
        assert client.get("/api/dashboard/summary", headers=headers).json() == first
        cached_queries = len(statements)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert cached_queries <= 4  # session user + freshness key, not the ~10 summary queries
    client.post("/api/scans/results", json=upload_payload("baseline", commit_sha="c" * 40), headers=ci.headers)
    assert client.get("/api/dashboard/summary", headers=headers).json()["totals"]["scans"] == 2  # not stale


# --- GitHub OAuth -------------------------------------------------------------


def test_login_redirects_to_github_with_state(client, monkeypatch):
    monkeypatch.setattr(settings, "github_client_id", "")  # independent of the developer's .env
    unconfigured = client.get("/api/auth/github/login", follow_redirects=False)
    assert unconfigured.headers["location"] == f"{settings.frontend_url}/login?error=oauth_not_configured"
    monkeypatch.setattr(settings, "github_client_id", "client-123")
    r = client.get("/api/auth/github/login", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith("https://github.com/login/oauth/authorize")
    state = r.cookies.get("cs_oauth_state") or r.headers["set-cookie"].split("cs_oauth_state=")[1].split(";")[0]
    assert f"state={state}" in r.headers["location"]


def test_callback_rejects_state_mismatch(client):
    r = client.get("/api/auth/github/callback?code=c&state=evil", headers={"Cookie": "cs_oauth_state=good"},
                   follow_redirects=False)
    assert r.status_code == 400


def test_callback_creates_developer_and_issues_session(client, db, monkeypatch):
    monkeypatch.setattr(auth_routes, "fetch_github_user", lambda code: {"id": 777, "login": "octocat"})
    r = client.get("/api/auth/github/callback?code=c&state=s", headers={"Cookie": "cs_oauth_state=s"},
                   follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == settings.frontend_url
    cookie = next(c for c in r.headers.get_list("set-cookie") if c.startswith("cs_session="))
    assert all(flag in cookie.lower() for flag in ("httponly", "secure", "samesite=lax"))

    user = db.scalar(select(User).where(User.github_user_id == 777))
    assert (user.name, user.role) == ("octocat", "developer")
    [event] = audit_events(db, "auth.login")
    assert event.metadata_redacted["created"] is True

    session = cookie.split("=", 1)[1].split(";")[0]
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {session}"}).json()["id"] == user.id


def test_existing_user_keeps_role_on_login(client, db, make_user, monkeypatch):
    admin = make_user("admin")
    monkeypatch.setattr(auth_routes, "fetch_github_user", lambda code: {"id": admin.github_user_id, "login": "x"})
    client.get("/api/auth/github/callback?code=c&state=s", headers={"Cookie": "cs_oauth_state=s"},
               follow_redirects=False)
    db.refresh(admin)
    assert admin.role == "admin"


def test_openapi_documents_all_routes(client):
    paths = client.get("/openapi.json").json()["paths"]
    for path in ("/api/scans/results", "/api/repositories", "/api/repositories/{repository_id}/scans",
                 "/api/scans/{scan_id}", "/api/scans/{scan_id}/findings", "/api/findings/{finding_id}",
                 "/api/repositories/{repository_id}/policy", "/api/dashboard/summary", "/api/auth/github/login"):
        assert path in paths
