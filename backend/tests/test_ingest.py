"""POST /api/scans/results: ingestion, engine decisions, idempotency, validation and CI auth."""

import json
from datetime import UTC, datetime, timedelta

from conftest import REPO, SAMPLES, auth_headers
from sqlalchemy import func, select, text, update

from app.config import settings
from app.models import AuditEvent, Decision, Finding, PolicyException, Scan
from app.normalize import normalize
from app.policy import templates

URL = "/api/scans/results"


def upload(client, ci, body):
    return client.post(URL, json=body, headers=ci.headers)


def decision(response) -> dict:
    return response.json()["decision"]


def rules(d) -> set[str]:
    return {r["rule"] for r in d["decision_reasons"]}


def status_of(d, tool) -> dict:
    return next(s for s in d["scanner_statuses"] if s["tool"] == tool)


# --- ingestion & decisions ----------------------------------------------------


def test_vulnerable_upload_blocks_with_explained_reasons(client, ci, upload_payload, db):
    r = upload(client, ci, upload_payload())
    assert r.status_code == 201, r.text
    assert (r.json()["created"], r.json()["finding_count"]) == (True, 9)
    d = decision(r)
    assert (d["decision"], d["decisive_rule"], d["policy_name"], d["policy_version"]) == ("BLOCK", "secret", "strict", 0)
    assert d["policy_hash"] == templates()["strict"].sha256()
    assert (d["repository"], d["commit_sha"], d["scan_id"]) == (REPO, "a" * 40, r.json()["scan_id"])
    assert {"secret", "severity.critical", "severity.high", "severity.medium", "risk_score"} <= rules(d)
    assert d["risk_score"] == 49  # 2 critical x10 + 5 high x5 + 2 medium x2
    assert d["counts_by_severity"] == {"critical": 2, "high": 5, "medium": 2, "low": 0, "info": 0, "unknown": 0}
    assert [s["status"] for s in d["scanner_statuses"]] == ["ok", "ok", "ok"]

    # Reasons cite real finding IDs, and every finding is in exactly one reason.
    stored = set(db.scalars(select(Finding.id).where(Finding.scan_id == d["scan_id"])))
    cited = [i for reason in d["decision_reasons"] for i in reason["finding_ids"]]
    assert sorted(cited) == sorted(stored)

    event = db.scalar(select(AuditEvent).where(AuditEvent.event_type == "scan.ingested",
                                               AuditEvent.object_id == str(d["scan_id"])))
    assert (event.metadata_redacted["decision"], event.metadata_redacted["policy"]) == ("BLOCK", "strict@v0")


def test_stored_decision_matches_upload_response(client, ci, upload_payload, make_user):
    r = upload(client, ci, upload_payload())
    stored = client.get(f"/api/scans/{r.json()['scan_id']}/decision", headers=auth_headers(make_user()))
    assert stored.json() == decision(r)


def test_raw_secret_is_never_stored(client, ci, upload_payload, db):
    secret = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())[0]["Secret"]
    assert upload(client, ci, upload_payload()).status_code == 201
    for table in ("findings", "decisions", "scans", "audit_events"):
        dump = " ".join(db.scalars(text(f"SELECT t::text FROM {table} t")))
        assert secret not in dump, table


def test_clean_baseline_passes(client, ci, upload_payload):
    d = decision(upload(client, ci, upload_payload("baseline")))
    assert (d["decision"], d["decisive_rule"], d["risk_score"]) == ("PASS", None, 0)
    assert "pass" in rules(d)


def test_missing_scanner_fails_closed_on_protected_branch(client, ci, upload_payload):
    body = upload_payload("baseline")
    del body["results"]["osv-scanner"]
    d = decision(upload(client, ci, body))
    assert (d["decision"], d["decisive_rule"]) == ("BLOCK", "scanner.completeness")
    assert status_of(d, "osv-scanner")["status"] == "missing"


def test_missing_scanner_only_warns_on_unprotected_branch(client, ci, upload_payload):
    body = upload_payload("baseline", base_branch="develop")
    del body["results"]["osv-scanner"]
    assert decision(upload(client, ci, body))["decision"] == "WARN"


def test_failed_scanner_in_manifest_blocks(client, ci, upload_payload):
    body = upload_payload("baseline")
    body["manifest"]["scanners"]["semgrep"]["status"] = "failed"
    d = decision(upload(client, ci, body))
    assert (d["decision"], status_of(d, "semgrep")["status"]) == ("BLOCK", "failed")


def test_malformed_scanner_output_is_recorded_as_invalid_and_blocks(client, ci, upload_payload):
    body = upload_payload("baseline")
    body["results"]["semgrep"] = {"not": "semgrep output"}
    r = upload(client, ci, body)
    assert r.status_code == 201
    semgrep = status_of(decision(r), "semgrep")
    assert semgrep["status"] == "invalid" and "results" in semgrep["detail"]
    assert decision(r)["decision"] == "BLOCK"


# --- raw scanner output ---------------------------------------------------------


def raw_output(client, scan_id, user) -> dict[str, dict]:
    r = client.get(f"/api/scans/{scan_id}/raw-output", headers=auth_headers(user))
    assert r.status_code == 200, r.text
    return {o["tool"]: o for o in r.json()}


def test_raw_output_is_kept_as_uploaded_with_secrets_masked(client, ci, upload_payload, make_user):
    body = upload_payload()
    body["manifest"]["scanners"]["osv-scanner"]["stderr"] = "Scanning dir .\nScanned package-lock.json: 3 packages\n"
    out = raw_output(client, upload(client, ci, body).json()["scan_id"], make_user())

    assert list(out) == ["semgrep", "gitleaks", "osv-scanner"]
    # Serialized the way run_scanners.py writes <tool>.json, so it matches the CI artifact.
    assert out["semgrep"]["stdout"] == json.dumps(body["results"]["semgrep"], indent=1)
    assert (out["semgrep"]["status"], out["semgrep"]["exit_code"], out["semgrep"]["stderr"]) == ("ok", 0, None)
    assert (out["osv-scanner"]["exit_code"], out["osv-scanner"]["stderr"]) == (1, body["manifest"]["scanners"]
                                                                              ["osv-scanner"]["stderr"])
    secret = body["results"]["gitleaks"][0]["Secret"]
    assert secret not in out["gitleaks"]["stdout"] and secret[:4] + "****" in out["gitleaks"]["stdout"]
    assert json.loads(out["gitleaks"]["stdout"])[0]["RuleID"] == "github-pat"  # still valid JSON


def test_secret_gitleaks_reported_is_masked_even_without_a_known_pattern(client, ci, upload_payload, make_user):
    secret = "Zq8-vN3rT6yW1xK4mP"  # no redaction regex knows this shape; only Gitleaks' report says it is a secret
    body = upload_payload()
    body["results"]["gitleaks"][0] |= {"Secret": secret, "Match": f"key {secret}"}
    body["manifest"]["scanners"]["gitleaks"]["stderr"] = f"debug: matched {secret}"
    out = raw_output(client, upload(client, ci, body).json()["scan_id"], make_user())["gitleaks"]
    assert secret not in out["stdout"] + out["stderr"]


def test_failed_scanner_raw_output_keeps_its_output_and_exit_code(client, ci, upload_payload, make_user):
    body = upload_payload("baseline")
    del body["results"]["semgrep"]
    body["manifest"]["scanners"]["semgrep"] |= {"status": "failed", "exit_code": 2, "stdout": '{"errors": [{"message"',
                                                "stderr": "x" * 70_000 + "Fatal: invalid rule"}
    out = raw_output(client, upload(client, ci, body).json()["scan_id"], make_user())["semgrep"]
    assert (out["status"], out["exit_code"], out["stdout"]) == ("failed", 2, '{"errors": [{"message"')
    assert out["stderr"].endswith("Fatal: invalid rule") and len(out["stderr"]) == 64 * 1024  # the tail is kept


def test_raw_output_is_empty_for_scans_from_before_it_was_kept(client, ci, upload_payload, make_user, db):
    scan_id = upload(client, ci, upload_payload()).json()["scan_id"]
    db.execute(update(Scan).where(Scan.id == scan_id).values(raw_outputs_json=None))
    assert raw_output(client, scan_id, make_user()) == {}
    assert client.get("/api/scans/999999/raw-output", headers=auth_headers(make_user())).status_code == 404


# --- idempotency --------------------------------------------------------------


def test_same_upload_twice_is_idempotent(client, ci, upload_payload, db):
    first = upload(client, ci, upload_payload())
    second = upload(client, ci, upload_payload())
    assert (first.status_code, second.status_code) == (201, 200)
    assert second.json()["scan_id"] == first.json()["scan_id"]
    assert second.json()["created"] is False
    assert decision(second) == decision(first)
    assert db.scalar(select(func.count()).select_from(Scan)) == 1
    assert db.scalar(select(func.count()).select_from(Decision)) == 1
    assert db.scalar(select(func.count()).select_from(AuditEvent)
                     .where(AuditEvent.event_type == "scan.ingested")) == 1


def test_different_results_for_same_key_conflict(client, ci, upload_payload):
    assert upload(client, ci, upload_payload()).status_code == 201
    assert upload(client, ci, upload_payload("baseline")).status_code == 409


def test_same_commit_with_other_scan_type_is_a_new_scan(client, ci, upload_payload):
    a = upload(client, ci, upload_payload()).json()["scan_id"]
    b = upload(client, ci, upload_payload(scan_type="push", branch="main", base_branch=None, pr_number=None))
    assert b.status_code == 201 and b.json()["scan_id"] != a


# --- validation & size --------------------------------------------------------


def test_invalid_envelope_rejected_without_echoing_input(client, ci, upload_payload):
    secret = "ghp_" + "Q1w2E3r4" * 5  # fake
    r = upload(client, ci, upload_payload(commit_sha="not-a-sha", surprise=secret))
    assert r.status_code == 422
    assert secret not in r.text
    assert {tuple(e["loc"]) for e in r.json()["detail"]} >= {("body", "commit_sha"), ("body", "surprise")}


def test_pull_request_needs_pr_number_and_base_branch(client, ci, upload_payload):
    assert upload(client, ci, upload_payload(pr_number=None)).status_code == 422


def test_upload_size_limit(client, ci, upload_payload, monkeypatch):
    monkeypatch.setattr(settings, "max_upload_bytes", 2000)
    assert upload(client, ci, upload_payload()).status_code == 413


# --- CI authorization ---------------------------------------------------------


def test_upload_requires_valid_ci_token(client, ci, upload_payload, make_user):
    body = upload_payload()
    assert client.post(URL, json=body).status_code == 401
    assert client.post(URL, json=body, headers={"Authorization": "Bearer cst_" + "x" * 43}).status_code == 401
    # A dashboard session, even an admin's, is not a CI token.
    assert client.post(URL, json=body, headers=auth_headers(make_user("admin"))).status_code == 401


def test_ci_token_cannot_upload_for_another_repository(client, ci, upload_payload):
    assert upload(client, ci, upload_payload(repository="acme/other")).status_code == 403


# --- exceptions & history -----------------------------------------------------


def sample_finding(tool, predicate):
    findings = normalize(tool, (SAMPLES / "vulnerable-demo" / f"{tool}.json").read_bytes(), REPO)
    return next(f for f in findings if predicate(f))


def add_exception(db, ci, make_user, fingerprint, **overrides):
    fields = dict(fingerprint=fingerprint, repository_id=ci.repo.id, reason="accepted risk", status="approved",
                  requested_by=make_user().id, approved_by=make_user("reviewer").id,
                  expires_at=datetime.now(UTC) + timedelta(days=7))
    db.add(PolicyException(**fields | overrides))


def test_approved_exception_waives_high_finding(client, ci, upload_payload, db, make_user):
    sqli = sample_finding("semgrep", lambda f: "sql" in f.rule_id)
    add_exception(db, ci, make_user, sqli.fingerprint)
    d = decision(upload(client, ci, upload_payload()))
    waived = next(r for r in d["decision_reasons"] if r["rule"] == "exceptions")
    row = db.scalar(select(Finding).where(Finding.fingerprint == sqli.fingerprint))
    assert waived["finding_ids"] == [row.id] and row.status == "excepted"
    high = next(r for r in d["decision_reasons"] if r["rule"] == "severity.high")
    assert row.id not in high["finding_ids"] and len(high["finding_ids"]) == 4


def test_strict_policy_does_not_let_exceptions_waive_secrets(client, ci, upload_payload, db, make_user):
    leak = sample_finding("gitleaks", lambda f: True)
    add_exception(db, ci, make_user, leak.fingerprint)
    d = decision(upload(client, ci, upload_payload()))
    secret = next(r for r in d["decision_reasons"] if r["rule"] == "secret")
    assert secret["effect"] == "BLOCK" and "does not allow waiving secret" in secret["explanation"]
    assert "exceptions" not in rules(d)


def test_first_seen_carries_over_between_commits(client, ci, upload_payload, db):
    first = upload(client, ci, upload_payload()).json()["scan_id"]
    second = upload(client, ci, upload_payload(commit_sha="b" * 40)).json()["scan_id"]
    old = {f.fingerprint: f for f in db.scalars(select(Finding).where(Finding.scan_id == first))}
    new = db.scalars(select(Finding).where(Finding.scan_id == second)).all()
    assert len(new) == 9
    for f in new:
        assert f.first_seen == old[f.fingerprint].first_seen
        assert f.last_seen > f.first_seen
