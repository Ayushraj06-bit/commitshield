"""Fixes for the remaining limitations: GitHub OIDC uploads from the trusted workflow only, line-drift-tolerant
tracking keys, a rate-limit store shared by all workers, and scanner configs a pull request can't override."""

import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import jwt
import pytest
from conftest import REPO, SAMPLES, auth_headers
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from test_ci_scripts import run_scanners, upload

from app import oidc
from app.config import settings
from app.models import AuditEvent, Finding, PolicyException, RateLimitWindow
from app.normalize import normalize
from app.security import DatabaseStore, RateLimiter

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def github_oidc(monkeypatch):
    """GitHub's JWKS replaced by our test key (no network)."""
    monkeypatch.setattr(oidc, "_jwks", SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=KEY.public_key())))


def oidc_token(ci, **overrides) -> str:
    now = int(time.time())
    claims = {"iss": oidc.ISSUER, "aud": "commitshield", "iat": now, "exp": now + 300,
              "repository": REPO, "repository_id": str(ci.repo.github_repo_id), "event_name": "pull_request_target",
              "workflow_ref": f"{REPO}/.github/workflows/commitshield.yml@refs/heads/main", "run_id": "42",
              "run_attempt": "1"} | overrides
    return jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "test-key"})


def upload_with(client, token, body):
    return client.post("/api/scans/results", json=body, headers={"Authorization": f"Bearer {token}"})


# --- GitHub OIDC ------------------------------------------------------------------------------


def test_oidc_token_from_the_trusted_workflow_is_accepted_and_audited(client, ci, upload_payload, github_oidc, db):
    r = upload_with(client, oidc_token(ci), upload_payload())
    assert r.status_code == 201, r.text
    event = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "scan.ingested"))
    assert (event.metadata_redacted["auth"], event.metadata_redacted["run"]) == ("oidc", f"{REPO} run 42 attempt 1")


@pytest.mark.parametrize("overrides, status", [
    # The PR's own workflow file (pull_request event, merge ref): exactly what an attacker could edit.
    ({"workflow_ref": f"{REPO}/.github/workflows/commitshield.yml@refs/pull/7/merge", "event_name": "pull_request"}, 403),
    ({"workflow_ref": f"{REPO}/.github/workflows/evil.yml@refs/heads/main"}, 403),       # another workflow
    ({"workflow_ref": f"{REPO}/.github/workflows/commitshield.yml@refs/heads/dev"}, 403),  # not the default branch
    ({"event_name": "pull_request"}, 403),
    ({"aud": "someone-else"}, 401),
    ({"iss": "https://evil.example"}, 401),
    ({"exp": int(time.time()) - 10}, 401),
    ({"repository_id": "999999999"}, 403),  # repository not registered
])
def test_oidc_tokens_that_are_not_from_the_trusted_workflow_are_rejected(client, ci, upload_payload, github_oidc,
                                                                          overrides, status):
    assert upload_with(client, oidc_token(ci, **overrides), upload_payload()).status_code == status


def test_token_signed_by_another_key_is_rejected(client, ci, upload_payload, github_oidc, monkeypatch):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode(jwt.decode(oidc_token(ci), options={"verify_signature": False}), other, algorithm="RS256",
                        headers={"kid": "test-key"})
    assert upload_with(client, forged, upload_payload()).status_code == 401


def test_session_jwts_never_trigger_a_key_fetch(client, ci, upload_payload, monkeypatch, make_user):
    from conftest import auth_headers

    monkeypatch.setattr(oidc, "_jwks", SimpleNamespace(get_signing_key_from_jwt=lambda t: pytest.fail("fetched keys")))
    r = client.post("/api/scans/results", json=upload_payload(), headers=auth_headers(make_user("admin")))
    assert r.status_code == 401


def test_ci_tokens_can_be_switched_off(client, ci, upload_payload, monkeypatch):
    monkeypatch.setattr(settings, "allow_ci_tokens", False)
    r = upload_with(client, ci.token, upload_payload())
    assert r.status_code == 401 and "OIDC" in r.json()["detail"]


def test_upload_script_uses_oidc_when_no_ci_token(monkeypatch):
    seen = {}

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"value": "oidc-jwt"}).encode()

    def fake_urlopen(request, timeout):
        seen["url"], seen["auth"] = request.full_url, request.headers["Authorization"]
        return Reply()

    monkeypatch.setattr(upload.urllib.request, "urlopen", fake_urlopen)
    token = upload.oidc_token({"ACTIONS_ID_TOKEN_REQUEST_URL": "https://actions.example/token?x=1",
                               "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runtime"})
    assert token == "oidc-jwt" and seen["url"].endswith("&audience=commitshield") and seen["auth"] == "bearer runtime"
    assert upload.oidc_token({}) is None


# --- line-drift-tolerant tracking ------------------------------------------------------------


def semgrep_at(line: int, lines_before: int = 0) -> bytes:
    text = ['cursor.execute("SELECT * FROM t WHERE a = \'" + name + "\'")']
    return json.dumps({"results": [{
        "check_id": "commitshield.python.sql-string-building", "path": "app.py",
        "start": {"line": line, "col": 5}, "end": {"line": line},
        "extra": {"message": "sql", "severity": "ERROR", "metadata": {},
                  "commitshield_context": {"start": line, "lines": text}}}]}).encode()


def test_moving_code_keeps_the_tracking_key_but_not_the_fingerprint():
    [a] = normalize("semgrep", semgrep_at(20), REPO)
    [b] = normalize("semgrep", semgrep_at(31), REPO)
    assert a.fingerprint != b.fingerprint and a.track_key == b.track_key
    [c] = normalize("semgrep", semgrep_at(20).replace(b"name +", b"other +"), REPO)
    assert c.track_key != a.track_key  # different code = different finding


def test_first_seen_and_exceptions_follow_moved_code(client, ci, upload_payload, db, make_user):
    def body(sha, line):
        payload = upload_payload()
        payload["commit_sha"] = sha
        payload["results"]["semgrep"] = json.loads(semgrep_at(line))
        return payload

    first = client.post("/api/scans/results", json=body("a" * 40, 20), headers=ci.headers).json()["scan_id"]
    original = db.scalar(select(Finding).where(Finding.scan_id == first, Finding.source_tool == "semgrep"))
    db.add(PolicyException(fingerprint=original.fingerprint, track_key=original.track_key, repository_id=ci.repo.id,
                           reason="accepted for now", status="approved", severity="high", required_approvals=2,
                           requested_by=make_user().id, approved_by=make_user("reviewer").id,
                           second_approver_id=make_user("maintainer").id,
                           expires_at=datetime.now(UTC) + timedelta(days=5)))
    db.flush()
    second = client.post("/api/scans/results", json=body("b" * 40, 45), headers=ci.headers).json()
    moved = db.scalar(select(Finding).where(Finding.scan_id == second["scan_id"], Finding.source_tool == "semgrep"))
    assert moved.fingerprint != original.fingerprint
    assert moved.first_seen == original.first_seen
    assert moved.status == "excepted"
    assert any(r["rule"] == "exceptions" for r in second["decision"]["decision_reasons"])
    # The finding drawer shows the exception that waived the moved finding.
    detail = client.get(f"/api/findings/{moved.id}", headers=auth_headers(make_user())).json()
    assert detail["exception"] is not None and detail["exception"]["state"] == "active"


# --- shared rate-limit store ------------------------------------------------------------------


def test_database_rate_limit_store_is_shared_between_workers(engine, monkeypatch):
    factory = sessionmaker(engine)
    monkeypatch.setattr(settings, "rate_limit_auth_per_minute", 2)
    worker_a, worker_b = RateLimiter(DatabaseStore(factory)), RateLimiter(DatabaseStore(factory))
    now = time.time()
    ip = f"203.0.113.{int(now) % 250}"
    assert worker_a.check("/api/auth/me", ip, now) is None
    assert worker_b.check("/api/auth/me", ip, now) is None
    assert worker_a.check("/api/auth/me", ip, now) is not None  # third request across both workers
    with factory() as db:
        assert db.scalar(select(RateLimitWindow.count).where(RateLimitWindow.key == f"/api/auth/|{ip}")) == 3
        db.query(RateLimitWindow).delete()
        db.commit()


def test_rate_limiting_fails_open_if_the_store_breaks():
    broken = RateLimiter(SimpleNamespace(hit=lambda key, window: 1 / 0))
    assert broken.check("/api/auth/me", "198.51.100.1", time.time()) is None


# --- scanner configs a pull request can't override ------------------------------------------------


def test_scanner_commands_ignore_suppressions_from_the_scanned_repo(tmp_path):
    semgrep, _ = run_scanners._command("semgrep", run_scanners.SCANNERS["semgrep"], tmp_path, native=True)
    assert "--disable-nosem" in semgrep and "--no-rewrite-rule-ids" in semgrep
    assert any(a.startswith("--x-semgrepignore-filename=.commitshield-no-ignore-") for a in semgrep)
    assert not any(a.startswith("p/") for a in semgrep)  # no unpinned registry packs by default
    # Nothing in the PR checkout is excluded: an excluded dir (e.g. any ".commitshield/") is a hiding place.
    assert not any(a.startswith("--exclude") for a in semgrep)
    gitleaks, cwd = run_scanners._command("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=True)
    assert "--ignore-gitleaks-allow" in gitleaks and str(tmp_path) in gitleaks
    assert gitleaks[gitleaks.index("--config") + 1].endswith("gitleaks.toml")
    assert cwd == run_scanners.CONFIG and cwd != tmp_path  # gitleaks reads .gitleaksignore from its cwd
    osv, _ = run_scanners._command("osv-scanner", run_scanners.SCANNERS["osv-scanner"], tmp_path, native=True)
    assert osv[osv.index("--config") + 1].endswith("osv-scanner.toml")


def test_opt_in_registry_packs_are_hashed(monkeypatch, tmp_path):
    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"rules: []\n"

    monkeypatch.setenv("COMMITSHIELD_SEMGREP_REGISTRY", "p/python")
    monkeypatch.setattr(run_scanners, "_registry_cache", None)
    monkeypatch.setattr(run_scanners.urllib.request, "urlopen", lambda url, timeout: Reply())
    packs = run_scanners.registry_packs()
    assert packs["p/python"]["sha256"] == hashlib.sha256(b"rules: []\n").hexdigest()
    cmd, _ = run_scanners._command("semgrep", run_scanners.SCANNERS["semgrep"], tmp_path, native=True)
    assert str(packs["p/python"]["path"]) in cmd
    monkeypatch.setattr(run_scanners, "_registry_cache", None)


def test_gitleaks_absolute_paths_become_repo_relative():
    leaks = [{"File": "/src/app/config.py", "Fingerprint": "/src/app/config.py:github-pat:2"}]
    assert run_scanners.relativize_gitleaks(leaks, "/src") == [
        {"File": "app/config.py", "Fingerprint": "app/config.py:github-pat:2"}]


def test_manifest_records_rule_hashes_that_reach_the_scan(client, ci, upload_payload, db):
    body = upload_payload()
    body["manifest"]["scanners"]["semgrep"]["rules_sha256"] = {"commitshield": "ab" * 32}
    scan_id = client.post("/api/scans/results", json=body, headers=ci.headers).json()["scan_id"]
    from app.models import Scan

    assert db.get(Scan, scan_id).tool_versions_json["semgrep"]["rules_sha256"] == {"commitshield": "ab" * 32}
    assert SAMPLES.exists() and Path(run_scanners.RULES, "commitshield.yml").exists()
