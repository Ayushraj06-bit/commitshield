"""Reliability: what happens when parts of the pipeline misbehave. Each case must end in a safe, explained
state, never a silent PASS. (Scanner timeout and malformed runner output: test_security.py; duplicate and
failed webhooks: test_github.py; missing artifacts: test_ci_scripts.py.)"""

import io
import json
import urllib.error

import pytest
from test_ci_scripts import actions_env, artifacts, upload


def test_upload_script_retries_transient_errors_then_succeeds(monkeypatch, tmp_path):
    calls = []

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def flaky(request, timeout):
        calls.append(request.full_url)
        if len(calls) == 1:
            raise urllib.error.URLError("connection reset")
        if len(calls) == 2:
            raise urllib.error.HTTPError(request.full_url, 503, "busy", {}, io.BytesIO(b"busy"))
        return Reply(json.dumps({"scan_id": 1, "decision": {"decision": "PASS"}}).encode())

    monkeypatch.setattr(upload.urllib.request, "urlopen", flaky)
    monkeypatch.setattr(upload.time, "sleep", lambda s: None)
    result = upload.post("https://api.example", "cst_x", {"k": "v"})
    assert result["scan_id"] == 1 and len(calls) == 3


def test_upload_script_does_not_retry_client_errors(monkeypatch):
    calls = []

    def reject(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(request.full_url, 422, "bad", {}, io.BytesIO(b'{"detail": "bad"}'))

    monkeypatch.setattr(upload.urllib.request, "urlopen", reject)
    with pytest.raises(RuntimeError, match="HTTP 422"):
        upload.post("https://api.example", "cst_x", {})
    assert calls == [1]


def test_upload_script_gives_up_after_retries(monkeypatch):
    monkeypatch.setattr(upload.urllib.request, "urlopen",
                        lambda r, timeout: (_ for _ in ()).throw(urllib.error.URLError("down")))
    monkeypatch.setattr(upload.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError, match="cannot reach"):
        upload.post("https://api.example", "cst_x", {})


def test_no_artifacts_at_all_still_uploads_and_blocks(client, ci, tmp_path):
    empty = tmp_path / "artifacts"
    empty.mkdir()
    payload = upload.build_payload(empty, actions_env(tmp_path))
    assert payload["manifest"] == {"scanners": {}} and payload["results"] == {}
    d = client.post("/api/scans/results", json=payload, headers=ci.headers).json()["decision"]
    assert (d["decision"], d["decisive_rule"]) == ("BLOCK", "scanner.completeness")
    assert {s["status"] for s in d["scanner_statuses"]} == {"missing"}


def test_scanner_reported_failed_blocks_even_with_clean_results(client, ci, tmp_path):
    root = artifacts(tmp_path)
    manifest = root / "commitshield-semgrep" / "manifest.json"
    data = json.loads(manifest.read_text())
    data["scanners"]["semgrep"]["status"] = "failed"
    manifest.write_text(json.dumps(data))
    d = client.post("/api/scans/results", json=upload.build_payload(root, actions_env(tmp_path)),
                    headers=ci.headers).json()["decision"]
    assert d["decisive_rule"] == "scanner.completeness"


def test_database_down_makes_health_fail_loudly(client, db, monkeypatch):
    from sqlalchemy.exc import OperationalError

    def broken(*args, **kwargs):
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    monkeypatch.setattr(db, "execute", broken)
    r = client.get("/api/health")
    assert r.status_code == 503 and r.json()["database"] == "unreachable"
