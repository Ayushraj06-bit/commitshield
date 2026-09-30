"""API contracts across routes: every list endpoint paginates the same way, and every write route leaves an
audit event. Both tests inventory the app's routes, so a new route without coverage fails them."""

from datetime import UTC, datetime, timedelta

from conftest import auth_headers
from sqlalchemy import select

from app.main import app
from app.models import AuditEvent, Finding, Repository
from app.policy import templates

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Not audited on purpose: a dry-run validator, and webhooks (audited per event; see test_github.py).
NOT_WRITES = {("POST", "/api/policies/validate"), ("POST", "/api/webhooks/github")}
PAGINATED = {"/api/repositories", "/api/repositories/{repository_id}/scans", "/api/scans/{scan_id}/findings",
             "/api/exceptions", "/api/audit-events", "/api/users"}


def operations() -> dict[tuple[str, str], dict]:
    """(METHOD, path) -> OpenAPI operation. The spec is flat; app.routes nests included routers."""
    return {(method.upper(), path): op for path, ops in app.openapi()["paths"].items() for method, op in ops.items()}


def returns_page(op: dict) -> bool:
    schema = op["responses"].get("200", {}).get("content", {}).get("application/json", {}).get("schema", {})
    return schema.get("$ref", "").startswith("#/components/schemas/Page_")


def upload(client, ci, upload_payload, n: int) -> list[int]:
    return [client.post("/api/scans/results", json=upload_payload(commit_sha=f"{i + 1:040x}"),
                        headers=ci.headers).json()["scan_id"] for i in range(n)]


def test_every_list_endpoint_paginates(client, ci, upload_payload, db, make_user):
    admin = make_user("admin")
    headers = auth_headers(admin)
    make_user(), make_user("reviewer")
    db.add(Repository(github_repo_id=424243, full_name="acme/other"))
    db.flush()
    scan_ids = upload(client, ci, upload_payload, 2)
    finding_ids = db.scalars(select(Finding.id).where(Finding.scan_id == scan_ids[0]).order_by(Finding.id)).all()
    expires = (datetime.now(UTC) + timedelta(days=5)).isoformat()
    for fid in finding_ids[:2]:
        body = {"reason": "accepted risk for the demo", "expires_at": expires}
        assert client.post(f"/api/findings/{fid}/exceptions", json=body, headers=headers).status_code == 201

    urls = {"/api/repositories": "/api/repositories",
            "/api/repositories/{repository_id}/scans": f"/api/repositories/{ci.repo.id}/scans",
            "/api/scans/{scan_id}/findings": f"/api/scans/{scan_ids[0]}/findings",
            "/api/exceptions": "/api/exceptions", "/api/audit-events": "/api/audit-events", "/api/users": "/api/users"}
    listed = {path for (method, path), op in operations().items() if method == "GET" and returns_page(op)}
    assert listed == PAGINATED == set(urls)
    for path, url in urls.items():
        first = client.get(f"{url}?page=1&page_size=1", headers=headers).json()
        second = client.get(f"{url}?page=2&page_size=1", headers=headers).json()
        assert first["total"] >= 2 and first["total"] == second["total"], path
        assert (len(first["items"]), first["page"], first["page_size"]) == (1, 1, 1), path
        assert first["items"][0] != second["items"][0], path
        for bad in ("page=0", "page_size=0", "page_size=201"):
            assert client.get(f"{url}?{bad}", headers=headers).status_code == 422, (path, bad)


def test_every_write_route_records_an_audit_event(client, ci, upload_payload, db, make_user):
    admin, maintainer, reviewer, dev = make_user("admin"), make_user("maintainer"), make_user("reviewer"), make_user()
    [scan_id] = upload(client, ci, upload_payload, 1)
    fids = db.scalars(select(Finding.id).where(Finding.scan_id == scan_id).order_by(Finding.id)).all()
    expires = (datetime.now(UTC) + timedelta(days=5)).isoformat()
    covered: set[tuple[str, str]] = set()

    def call(method: str, route: str, url: str, user, expected_event: str, **kwargs):
        before = db.scalar(select(AuditEvent.id).order_by(AuditEvent.id.desc()).limit(1)) or 0
        response = client.request(method, url, headers=auth_headers(user), **kwargs)
        assert response.status_code < 300, (url, response.text)
        new = db.scalars(select(AuditEvent.event_type).where(AuditEvent.id > before)).all()
        assert expected_event in new, (url, new)
        covered.add((method, route))
        return response

    assert db.scalar(select(AuditEvent).where(AuditEvent.event_type == "scan.ingested"))
    covered.add(("POST", "/api/scans/results"))
    repo_id = call("POST", "/api/repositories", "/api/repositories", admin, "repository.created",
                   json={"github_repo_id": 777, "full_name": "acme/audited"}).json()["id"]
    call("POST", "/api/repositories/{repository_id}/ci-token", f"/api/repositories/{repo_id}/ci-token", admin,
         "repository.ci_token_rotated")
    call("PUT", "/api/repositories/{repository_id}/policy", f"/api/repositories/{repo_id}/policy", maintainer,
         "policy.updated", json=templates()["permissive"].model_dump(mode="json"))
    call("PATCH", "/api/repositories/{repository_id}/settings", f"/api/repositories/{repo_id}/settings", admin,
         "repository.settings_changed", json={"retention_days": 30})
    body = {"reason": "accepted risk for the demo", "expires_at": expires}
    first = call("POST", "/api/findings/{finding_id}/exceptions", f"/api/findings/{fids[0]}/exceptions", dev,
                 "exception.requested", json=body).json()["id"]
    second = client.post(f"/api/findings/{fids[1]}/exceptions", json=body, headers=auth_headers(dev)).json()["id"]
    call("POST", "/api/exceptions/{exception_id}/approve", f"/api/exceptions/{first}/approve", reviewer,
         "exception.approved")
    call("POST", "/api/exceptions/{exception_id}/revoke", f"/api/exceptions/{first}/revoke", reviewer,
         "exception.revoked")
    call("POST", "/api/exceptions/{exception_id}/reject", f"/api/exceptions/{second}/reject", reviewer,
         "exception.rejected")
    call("PATCH", "/api/users/{user_id}/role", f"/api/users/{dev.id}/role", admin, "user.role_changed",
         json={"role": "reviewer"})
    call("POST", "/api/system/retention/run", "/api/system/retention/run", admin, "retention.purged")
    call("POST", "/api/auth/logout", "/api/auth/logout", admin, "auth.logout")

    writes = {key for key in operations() if key[0] in WRITE_METHODS}
    assert writes - NOT_WRITES == covered


def test_every_error_has_the_same_json_shape(client, caplog):
    from fastapi.testclient import TestClient

    @app.get("/api/_test_boom", include_in_schema=False)
    def boom():
        raise RuntimeError("db url postgresql://app:hunter2hunter2@db/x")  # would leak if echoed

    try:
        raw = TestClient(app, raise_server_exceptions=False)
        responses = [raw.get("/api/scans/1"), raw.get("/api/nope"), raw.delete("/api/health"), raw.get("/api/_test_boom")]
    finally:
        app.router.routes[:] = [r for r in app.router.routes if getattr(r, "path", "") != "/api/_test_boom"]
    assert [r.status_code for r in responses] == [401, 404, 405, 500]
    for r in responses:
        assert r.headers["content-type"] == "application/json" and isinstance(r.json()["detail"], str)
    assert "hunter2" not in responses[-1].text


def test_every_list_endpoint_filters(client, ci, upload_payload, db, make_user):
    admin = make_user("admin")
    headers = auth_headers(admin)
    make_user("reviewer")
    db.add(Repository(github_repo_id=424244, full_name="acme/other-service"))
    db.flush()
    client.post("/api/scans/results", json=upload_payload(), headers=ci.headers)  # PR #1, BLOCK
    client.post("/api/scans/results", json=upload_payload("baseline", commit_sha="b" * 40, scan_type="push",
                                                          branch="main", pr_number=None, base_branch=None),
                headers=ci.headers)  # push to main, PASS

    def get(url):
        response = client.get(url, headers=headers)
        assert response.status_code == 200, (url, response.text)
        return response.json()

    scans = f"/api/repositories/{ci.repo.id}/scans"
    assert [s["scan_type"] for s in get(f"{scans}?scan_type=push")["items"]] == ["push"]
    assert [s["outcome"] for s in get(f"{scans}?outcome=BLOCK")["items"]] == ["BLOCK"]
    assert [s["pr_number"] for s in get(f"{scans}?pr_number=1")["items"]] == [1]
    assert [s["branch"] for s in get(f"{scans}?branch=main")["items"]] == ["main"]
    assert [r["full_name"] for r in get("/api/repositories?q=OTHER")["items"]] == ["acme/other-service"]
    assert {u["role"] for u in get("/api/users?role=reviewer")["items"]} == {"reviewer"}
    assert client.get(f"{scans}?outcome=MAYBE", headers=headers).status_code == 422
