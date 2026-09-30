"""GitHub App client, the CommitShield check run, and the HMAC-verified webhook endpoint."""

import hashlib
import hmac
import json
import urllib.error
from types import SimpleNamespace

import jwt
import pytest
from conftest import REPO, SAMPLES
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from pydantic import SecretStr
from sqlalchemy import select

from app import github
from app.config import settings
from app.models import AuditEvent, Repository, WebhookDelivery

WEBHOOK_SECRET = "test-webhook-secret"


class FakeGitHub:
    """Stands in for github._send. `script` holds responses (or exceptions) returned before normal routing."""

    def __init__(self):
        self.calls, self.script, self.existing_checks, self.installation = [], [], [], {"id": 99}
        self.comments = []

    def __call__(self, method, url, headers, body):
        path = url.removeprefix(settings.github_api_url)
        self.calls.append(SimpleNamespace(method=method, path=path, headers=headers,
                                          body=json.loads(body) if body else None))
        if self.script:
            item = self.script.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        if path.endswith("/access_tokens"):
            return 201, {"token": "ghs_installation_token_for_tests", "expires_at": "2099-01-01T00:00:00Z"}
        if path.endswith("/installation"):
            return (200, self.installation) if self.installation else (404, None)
        if "/check-runs?" in path:
            return 200, {"check_runs": self.existing_checks}
        if "/issues/" in path and path.split("?")[0].endswith("/comments"):
            return (200, self.comments) if method == "GET" else (201, {"id": 900})
        if method == "PATCH" and "/issues/comments/" in path:
            return 200, {"id": int(path.rsplit("/", 1)[1])}
        if method == "POST" and path.endswith("/check-runs"):
            return 201, {"id": 1001}
        if method == "PATCH":
            return 200, {"id": int(path.rsplit("/", 1)[1])}
        return 404, None

    def made(self, method, fragment):
        return [c for c in self.calls if c.method == method and fragment in c.path]


@pytest.fixture
def gh(monkeypatch, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "app.pem").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    monkeypatch.setattr(settings, "github_app_id", "12345")
    monkeypatch.setattr(settings, "github_app_private_key_path", str(tmp_path / "app.pem"))
    monkeypatch.setattr(settings, "github_webhook_secret", SecretStr(WEBHOOK_SECRET))
    monkeypatch.setattr(github.time, "sleep", lambda s: None)
    fake = FakeGitHub()
    fake.public_key = key.public_key()
    monkeypatch.setattr(github, "_send", fake)
    github._private_key.cache_clear()
    github._tokens.clear()
    yield fake
    github._private_key.cache_clear()
    github._tokens.clear()


# --- client ---------------------------------------------------------------------


def test_app_jwt_is_short_lived_rs256(gh):
    claims = jwt.decode(github.app_jwt(), gh.public_key, algorithms=["RS256"])
    assert claims["iss"] == "12345" and claims["exp"] - claims["iat"] == 600


def test_retries_server_errors_and_network_errors_then_succeeds(gh):
    gh.script = [(502, None), urllib.error.URLError("reset")]
    assert github.request("GET", "/repos/acme/demo/installation", "t") == {"id": 99}
    assert len(gh.calls) == 3


def test_gives_up_after_three_attempts(gh):
    gh.script = [(503, None)] * 3
    with pytest.raises(github.GitHubError, match="HTTP 503"):
        github.request("GET", "/x", "t")
    assert len(gh.calls) == 3


def test_client_errors_are_not_retried(gh):
    gh.script = [(422, None)]
    with pytest.raises(github.GitHubError, match="HTTP 422"):
        github.request("POST", "/x", "t", {})
    assert len(gh.calls) == 1


def test_installation_token_is_repo_scoped_checks_only_and_cached(gh):
    assert github.installation_token(99, 424242) == github.installation_token(99, 424242)
    [call] = gh.made("POST", "/access_tokens")
    assert call.body == {"repository_ids": [424242], "permissions": {"checks": "write"}}
    assert call.headers["Authorization"].startswith("Bearer ey")  # app JWT, not a token


# --- check run from uploads -------------------------------------------------------


def upload(client, ci, body):
    return client.post("/api/scans/results", json=body, headers=ci.headers)


def test_upload_publishes_failure_check_with_full_summary(client, ci, upload_payload, gh, db):
    r = upload(client, ci, upload_payload())
    assert r.json()["check_run"] == "published"
    [created] = gh.made("POST", "/check-runs")
    body = created.body
    assert (body["name"], body["head_sha"], body["status"], body["conclusion"]) == (
        "CommitShield", "a" * 40, "completed", "failure")
    summary = body["output"]["summary"]
    assert summary.startswith("## BLOCK (decided by `secret`)")
    assert "| 2 | 5 | 2 | 0 | 0 | 0 |" in summary  # counts by severity
    assert "| BLOCK | `severity.critical` |" in summary  # matched policy rules
    assert summary.count("\n| critical |") + summary.count("\n| high |") == 5  # top 5 findings
    assert "ghp_****" in summary
    secret = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())[0]["Secret"]
    assert secret not in json.dumps(body)
    scan_id = r.json()["scan_id"]
    assert f"({settings.frontend_url}/scans/{scan_id})" in summary and body["details_url"].endswith(f"/scans/{scan_id}")
    levels = {a["annotation_level"] for a in body["output"]["annotations"]}
    assert "failure" in levels and all(a["path"] and a["start_line"] for a in body["output"]["annotations"])
    assert db.get(Repository, ci.repo.id).installation_id == 99  # discovered and stored
    assert db.scalar(select(AuditEvent).where(AuditEvent.event_type == "check_run.published")) is not None


def test_upload_completes_the_queued_check(client, ci, upload_payload, gh):
    gh.existing_checks = [{"id": 77, "status": "queued"}]
    upload(client, ci, upload_payload())
    assert not gh.made("POST", "/check-runs")
    [patched] = gh.made("PATCH", "/check-runs/77")
    assert patched.body["conclusion"] == "failure" and "head_sha" not in patched.body


def test_pass_is_success_and_warn_is_neutral(client, ci, upload_payload, gh):
    upload(client, ci, upload_payload("baseline"))
    body = upload_payload("baseline", commit_sha="b" * 40, base_branch="develop")
    del body["results"]["osv-scanner"]  # missing scanner on an unprotected branch -> WARN
    upload(client, ci, body)
    assert [c.body["conclusion"] for c in gh.made("POST", "/check-runs")] == ["success", "neutral"]


def test_publish_failure_never_fails_the_upload_and_a_rerun_repairs_it(client, ci, upload_payload, gh):
    gh.script = [(500, None)] * 3  # GitHub down during the first upload
    first = upload(client, ci, upload_payload())
    assert (first.status_code, first.json()["check_run"]) == (201, "failed")
    again = upload(client, ci, upload_payload())  # CI re-run: idempotent replay re-publishes
    assert (again.status_code, again.json()["check_run"]) == (200, "published")


@pytest.mark.parametrize("key", [None, b"not a pem key"])
def test_unusable_app_key_never_fails_the_upload(client, ci, upload_payload, gh, monkeypatch, tmp_path, key):
    path = tmp_path / "broken.pem"
    if key is not None:
        path.write_bytes(key)
    monkeypatch.setattr(settings, "github_app_private_key_path", str(path))
    github._private_key.cache_clear()
    response = upload(client, ci, upload_payload())
    assert (response.status_code, response.json()["check_run"]) == (201, "failed")
    with pytest.raises(github.GitHubError, match="private key"):
        github.app_jwt()


def test_check_run_states_without_app(client, ci, upload_payload, gh, monkeypatch):
    gh.installation = None
    assert upload(client, ci, upload_payload()).json()["check_run"] == "not_installed"
    monkeypatch.setattr(settings, "github_app_id", "")
    assert upload(client, ci, upload_payload(commit_sha="c" * 40)).json()["check_run"] == "not_configured"


# --- webhooks -----------------------------------------------------------------------


def send(client, event, payload, delivery="delivery-1", secret=WEBHOOK_SECRET, signature=None):
    body = json.dumps(payload).encode()
    sig = signature or "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return client.post("/api/webhooks/github", content=body, headers={
        "X-Hub-Signature-256": sig, "X-GitHub-Delivery": delivery, "X-GitHub-Event": event,
        "Content-Type": "application/json"})


def pr_event(repo_id=424242, sha="a" * 40, action="opened"):
    return {"action": action, "installation": {"id": 99}, "repository": {"id": repo_id, "full_name": REPO},
            "pull_request": {"number": 1, "head": {"sha": sha}}}


def deliveries(db):
    return db.scalars(select(WebhookDelivery).order_by(WebhookDelivery.id)).all()


def test_webhook_refused_when_secret_not_configured(client):
    assert send(client, "ping", {}).status_code == 503


def test_webhook_rejects_bad_or_missing_signatures(client, ci, gh, db):
    assert send(client, "pull_request", pr_event(), secret="wrong-secret").status_code == 401
    assert send(client, "pull_request", pr_event(), signature="sha256=" + "0" * 64).status_code == 401
    r = client.post("/api/webhooks/github", content=b"{}", headers={"X-GitHub-Event": "ping",
                                                                       "X-GitHub-Delivery": "x"})
    assert r.status_code == 401
    assert deliveries(db) == [] and gh.calls == []


def test_pull_request_opened_queues_a_pending_check(client, ci, gh, db):
    r = send(client, "pull_request", pr_event())
    assert r.json() == {"status": "processed"}
    [queued] = gh.made("POST", "/check-runs")
    assert (queued.body["name"], queued.body["status"], queued.body["head_sha"]) == ("CommitShield", "queued", "a" * 40)
    assert db.get(Repository, ci.repo.id).installation_id == 99
    [d] = deliveries(db)
    assert (d.delivery_id, d.event, d.action, d.status, d.attempts) == ("delivery-1", "pull_request", "opened",
                                                                         "processed", 1)


def test_duplicate_delivery_is_acknowledged_but_not_reprocessed(client, ci, gh):
    send(client, "pull_request", pr_event())
    assert send(client, "pull_request", pr_event()).json() == {"status": "duplicate"}
    assert len(gh.made("POST", "/check-runs")) == 1


def test_replayed_body_under_new_delivery_id_is_rejected(client, ci, gh):
    send(client, "pull_request", pr_event(), delivery="original")
    assert send(client, "pull_request", pr_event(), delivery="forged-new-id").json() == {"status": "duplicate"}
    assert len(gh.made("POST", "/check-runs")) == 1


def test_failed_delivery_is_retried_when_redelivered(client, ci, gh, db):
    gh.script = [(500, None)] * 3
    assert send(client, "pull_request", pr_event()).status_code == 502
    [d] = deliveries(db)
    assert (d.status, d.attempts) == ("failed", 1) and "HTTP 500" in d.error
    assert send(client, "pull_request", pr_event()).json() == {"status": "processed"}
    db.refresh(d)
    assert (d.status, d.attempts, d.error) == ("processed", 2, None)


def test_existing_check_is_never_reset_to_queued(client, ci, gh):
    gh.existing_checks = [{"id": 5, "status": "completed"}]
    assert send(client, "pull_request", pr_event(action="reopened")).json() == {"status": "processed"}
    assert not gh.made("POST", "/check-runs")


def test_irrelevant_events_are_ignored(client, ci, gh):
    assert send(client, "ping", {"zen": "hi"}, delivery="p").json() == {"status": "ignored"}
    assert send(client, "pull_request", pr_event(repo_id=1), delivery="u").json() == {"status": "ignored"}
    assert send(client, "pull_request", pr_event(action="closed"), delivery="c").json() == {"status": "ignored"}


def test_installation_events_register_and_unregister_repositories(client, gh, db):
    send(client, "installation", {"action": "created", "installation": {"id": 99},
                                  "repositories": [{"id": 777, "full_name": "acme/new"}]}, delivery="i1")
    repo = db.scalar(select(Repository).where(Repository.github_repo_id == 777))
    assert (repo.full_name, repo.installation_id) == ("acme/new", 99)
    send(client, "installation_repositories", {"action": "removed", "installation": {"id": 99},
                                               "repositories_added": [],
                                               "repositories_removed": [{"id": 777, "full_name": "acme/new"}]},
         delivery="i2")
    db.refresh(repo)
    assert repo.installation_id is None
    events = [e.event_type for e in db.scalars(select(AuditEvent).order_by(AuditEvent.id))]
    assert events == ["repository.installed", "repository.uninstalled"]
