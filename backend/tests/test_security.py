"""Security hardening: route authorization coverage, rate limits, security headers, redaction everywhere,
path traversal and option injection in the runner."""

import json
import logging
import re
import subprocess
from pathlib import Path

import pytest
from conftest import SAMPLES, auth_headers
from sqlalchemy import text

from app.config import settings
from app.main import app

# Routes reachable without a session. Each has its own protection, noted here.
PUBLIC = {
    ("GET", "/api/health"),                   # liveness only
    ("GET", "/api/auth/github/login"),        # starts OAuth
    ("GET", "/api/auth/github/callback"),     # OAuth state cookie check
    ("POST", "/api/webhooks/github"),         # HMAC signature
    ("POST", "/api/scans/results"),           # per-repository CI token
}
MIN_ROLE = {  # sensitive routes and the minimum role they need
    ("GET", "/api/users"): "admin",
    ("PATCH", "/api/users/{user_id}/role"): "admin",
    ("POST", "/api/repositories"): "admin",
    ("POST", "/api/repositories/{repository_id}/ci-token"): "admin",
    ("PATCH", "/api/repositories/{repository_id}/settings"): "admin",
    ("POST", "/api/system/retention/run"): "admin",
    ("GET", "/api/repositories/{repository_id}/policy"): "maintainer",
    ("PUT", "/api/repositories/{repository_id}/policy"): "maintainer",
    ("GET", "/api/repositories/{repository_id}/policy/versions"): "maintainer",
    ("POST", "/api/policies/validate"): "maintainer",
    ("GET", "/api/audit-events"): "reviewer",
    ("POST", "/api/exceptions/{exception_id}/approve"): "reviewer",
    ("POST", "/api/exceptions/{exception_id}/reject"): "reviewer",
}
ROLES_BELOW = {"admin": ["developer", "reviewer", "maintainer"], "maintainer": ["developer", "reviewer"],
               "reviewer": ["developer"]}


def api_routes() -> set[tuple[str, str]]:
    """Every API operation, from the OpenAPI spec (app.routes nests included routers, the spec is flat)."""
    return {(method.upper(), path) for path, ops in app.openapi()["paths"].items() if path.startswith("/api/")
            for method in ops}


def concrete(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


@pytest.mark.parametrize("method, path", sorted(api_routes() - PUBLIC))
def test_every_non_public_route_requires_a_session(client, method, path):
    r = client.request(method, concrete(path), json={})
    assert r.status_code == 401, f"{method} {path} answered {r.status_code} without credentials"


def test_route_inventory_is_real():
    routes = api_routes()
    assert PUBLIC <= routes and set(MIN_ROLE) <= routes
    assert len(routes - PUBLIC) >= 30  # guards against the auth test silently checking nothing


@pytest.mark.parametrize("route, minimum", sorted(MIN_ROLE.items()))
def test_sensitive_routes_reject_lower_roles(client, make_user, route, minimum):
    method, path = route
    for role in ROLES_BELOW[minimum]:
        r = client.request(method, concrete(path), json={}, headers=auth_headers(make_user(role)))
        assert r.status_code == 403, f"{role} got {r.status_code} on {method} {path}"


# --- rate limiting & headers ----------------------------------------------------------


def test_rate_limit_returns_429_with_retry_after(client, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_auth_per_minute", 3)
    codes = [client.get("/api/auth/me").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]
    r = client.get("/api/auth/me")
    assert 1 <= int(r.headers["retry-after"]) <= 60


def test_rate_limit_ignores_spoofed_forwarding_headers_by_default(client, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_auth_per_minute", 2)
    for i in range(3):
        r = client.get("/api/auth/me", headers={"X-Forwarded-For": f"10.0.0.{i}"})
    assert r.status_code == 429


def test_security_headers_on_api_responses(client):
    h = client.get("/api/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer" and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store" and "strict-transport-security" not in h  # plain HTTP in tests
    assert "content-security-policy" not in client.get("/docs").headers  # Swagger UI keeps working


def test_hsts_when_served_over_https_behind_trusted_proxy(client, monkeypatch):
    monkeypatch.setattr(settings, "trust_proxy_headers", True)
    h = client.get("/api/health", headers={"X-Forwarded-Proto": "https"}).headers
    assert h["strict-transport-security"].startswith("max-age=31536000")


# --- redaction everywhere ------------------------------------------------------------


def test_secret_never_reaches_logs_db_reports_or_api(client, ci, upload_payload, make_user, db, caplog):
    secret = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())[0]["Secret"]
    caplog.set_level(logging.DEBUG)
    scan_id = client.post("/api/scans/results", json=upload_payload(), headers=ci.headers).json()["scan_id"]
    headers = auth_headers(make_user("admin"))
    bodies = [client.get(u, headers=headers).text for u in (
        f"/api/scans/{scan_id}", f"/api/scans/{scan_id}/findings?page_size=50", f"/api/scans/{scan_id}/decision",
        f"/api/scans/{scan_id}/raw-output", "/api/audit-events", "/api/dashboard/summary")]
    bodies += [client.get(f"/api/scans/{scan_id}/report?format={f}", headers=headers).content.decode("latin-1")
               for f in ("json", "csv", "pdf")]
    for table in ("findings", "decisions", "scans", "audit_events"):
        bodies.append(" ".join(db.scalars(text(f"SELECT t::text FROM {table} t"))))
    bodies.append(caplog.text)
    assert all(secret not in b for b in bodies)


# --- scanner runner: path traversal & option injection ----------------------------------

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("run_scanners", SAMPLES.parent / "run_scanners.py")
run_scanners = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_scanners)


def test_runner_never_reads_outside_the_checkout(tmp_path):
    repo, outside = tmp_path / "repo", tmp_path / "secret.txt"
    repo.mkdir()
    outside.write_text("RUNNER_SECRET=do-not-leak\n")
    (repo / "ok.py").write_text("x = 1\n")
    try:
        (repo / "link.py").symlink_to(outside)
        links = ["link.py"]
    except OSError:  # symlinks need privileges on some Windows setups
        links = []
    for path in ["../secret.txt", str(outside), *links]:
        assert run_scanners._context(repo, path, 1, 1) is None, path
    assert run_scanners._context(repo, "ok.py", 1, 1) == {"start": 1, "lines": ["x = 1"]}


@pytest.mark.parametrize("bad", ["--output=/tmp/x", "main..--exec=id", "a b..c", "main;id..x", "..main", "main.."])
def test_runner_rejects_suspicious_git_ranges(bad, tmp_path):
    (tmp_path / ".git").mkdir()
    with pytest.raises(ValueError, match="suspicious git range"):
        run_scanners._command("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=True, git_range=bad)


def test_runner_accepts_sha_and_ref_ranges(tmp_path):
    (tmp_path / ".git").mkdir()
    for good in ("a1b2c3d..e4f5a6b", "main..feature/x", "origin/main..HEAD", "main..vulnerable-demo"):
        cmd, _ = run_scanners._command("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=True, git_range=good)
        assert good in cmd


def test_runner_never_uses_a_shell():
    source = (SAMPLES.parent / "run_scanners.py").read_text(encoding="utf-8")
    assert "shell=True" not in source and "os.system" not in source
    backend = "\n".join(p.read_text(encoding="utf-8") for p in Path("app").rglob("*.py"))
    assert "shell=True" not in backend and "os.system" not in backend and "subprocess" not in backend


def test_scanner_timeout_marks_the_scanner_failed(monkeypatch, tmp_path):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="semgrep", timeout=1)

    monkeypatch.setattr(run_scanners.subprocess, "run", hang)
    status, output = run_scanners.run("semgrep", run_scanners.SCANNERS["semgrep"], tmp_path, native=False)
    assert (status["status"], status["exit_code"], output) == ("failed", -1, None)
    assert "duration_s" in status


def test_hung_version_probe_marks_the_scanner_failed_instead_of_crashing(monkeypatch, tmp_path):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="semgrep --version", timeout=60)

    monkeypatch.setattr(run_scanners.subprocess, "run", hang)
    status, output = run_scanners.run("semgrep", run_scanners.SCANNERS["semgrep"], tmp_path, native=True)
    assert (status["status"], output) == ("failed", None)
    # The probe must not phone home (semgrep.dev) either: that is what hung on an egress-restricted runner.
    assert "--disable-version-check" in run_scanners.SCANNERS["semgrep"]["version_args"]


def test_malformed_scanner_json_marks_the_scanner_failed(monkeypatch, tmp_path):
    monkeypatch.setattr(run_scanners.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=b"not json {", stderr=b""))
    status, output = run_scanners.run("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=False)
    assert status["status"] == "failed" and output is None


def test_unreadable_commit_range_fails_gitleaks_instead_of_passing_unscanned(monkeypatch, tmp_path):
    """A shallow checkout made Gitleaks log the range as an error, scan 0 commits and still report 'no leaks'."""
    (tmp_path / ".git").mkdir()
    calls = []

    def fake_run(cmd, *args, **kwargs):
        calls.append(cmd)
        if cmd[0] == "git":
            return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: Invalid revision range a1b2c3d..e4f5a6b")
        return subprocess.CompletedProcess(cmd, 0, stdout=b"[]", stderr=b"")  # what gitleaks says regardless

    monkeypatch.setattr(run_scanners.subprocess, "run", fake_run)
    status, output = run_scanners.run("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=False,
                                      git_range="a1b2c3d..e4f5a6b")
    assert (status["status"], output) == ("failed", None)
    assert "Invalid revision range" in status["stderr"]
    assert all(c[0] == "git" for c in calls)  # gitleaks never ran on an unreadable range


def test_runner_keeps_stderr_and_failed_output_but_never_unparsed_gitleaks_output(monkeypatch, tmp_path):
    def scanner(stdout: bytes, code: int = 2):
        return lambda *a, **k: subprocess.CompletedProcess(a, code, stdout=stdout, stderr=b"warning: rule skipped\n")

    monkeypatch.setattr(run_scanners.subprocess, "run", scanner(b'{"errors": ["bad rule"]}'))
    status, output = run_scanners.run("semgrep", run_scanners.SCANNERS["semgrep"], tmp_path, native=False)
    assert (status["status"], status["exit_code"], output) == ("failed", 2, None)
    assert (status["stdout"], status["stderr"]) == ('{"errors": ["bad rule"]}', "warning: rule skipped\n")

    # A Gitleaks report that didn't parse can't be masked, so it never leaves the runner.
    monkeypatch.setattr(run_scanners.subprocess, "run", scanner(b'[{"Secret": "ghp_unmasked', code=0))
    status, _ = run_scanners.run("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=False)
    assert status["status"] == "failed" and "stdout" not in status and status["stderr"]

    monkeypatch.setattr(run_scanners.subprocess, "run", scanner(b"[]", code=0))  # ok: stdout goes in <tool>.json
    status, output = run_scanners.run("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=False)
    assert (status["status"], output, "stdout" in status) == ("ok", b"[]", False)


def test_startup_refuses_the_example_jwt_secret():
    """The .env.example placeholder is 45 chars, so a length check alone let the API start with a publicly
    known signing key: anyone could forge an admin session (the demo exposes the API through a tunnel)."""
    from pydantic import ValidationError

    from app.config import Settings

    example = Path(__file__).parents[2] / ".env.example"  # not mounted inside the compose container
    placeholder = next((line.split("=", 1)[1] for line in example.read_text().splitlines()
                        if line.startswith("JWT_SECRET=")), None) if example.exists() else None
    placeholder = placeholder or "replace-me-with-at-least-32-random-characters"
    with pytest.raises(ValidationError, match="placeholder"):
        Settings(database_url="postgresql+psycopg://x@localhost/x", jwt_secret=placeholder)
    assert Settings(database_url="postgresql+psycopg://x@localhost/x", jwt_secret="k" * 48).jwt_secret


def test_settings_errors_never_echo_the_secret_value():
    from pydantic import ValidationError

    from app.config import Settings

    with pytest.raises(ValidationError) as exc:
        Settings(database_url="postgresql+psycopg://x@localhost/x", jwt_secret="real-but-too-short-XYZ")
    assert "real-but-too-short-XYZ" not in str(exc.value)
