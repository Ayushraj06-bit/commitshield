"""GitHub App webhooks: HMAC-verified, deduplicated by delivery ID (and body hash), retry-safe."""

import hashlib
import hmac
import json
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import checks, github
from app.audit import audit
from app.config import settings
from app.db import DB
from app.models import Repository, WebhookDelivery

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

PR_ACTIONS = {"opened", "synchronize", "reopened"}


async def raw_body(request: Request) -> bytes:
    return await request.body()  # HMAC must be computed over the exact bytes GitHub sent


def _register(db: Session, installation_id: int | None, repos: list[dict]) -> None:
    for item in repos:
        repo = (db.scalar(select(Repository).where(Repository.github_repo_id == item["id"]))
                or db.scalar(select(Repository).where(Repository.full_name == item["full_name"])))
        if repo is None:
            repo = Repository(github_repo_id=item["id"], full_name=item["full_name"])
            db.add(repo)
        repo.github_repo_id, repo.full_name, repo.installation_id = item["id"], item["full_name"], installation_id
        db.flush()
        audit(db, None, "repository.installed" if installation_id else "repository.uninstalled", "repository",
              repo.id, full_name=repo.full_name, installation_id=installation_id)


def handle(db: Session, event: str, payload: dict) -> str:
    """Apply one webhook event. Returns processed | ignored. Raises GitHubError when GitHub calls fail."""
    action = payload.get("action")
    installation_id = (payload.get("installation") or {}).get("id")
    if event == "installation" and action in ("created", "new_permissions_accepted", "unsuspend"):
        _register(db, installation_id, payload.get("repositories") or [])
    elif event == "installation" and action in ("deleted", "suspend"):
        _register(db, None, [{"id": r.github_repo_id, "full_name": r.full_name} for r in db.scalars(
            select(Repository).where(Repository.installation_id == installation_id))])
    elif event == "installation_repositories":
        _register(db, installation_id, payload.get("repositories_added") or [])
        _register(db, None, payload.get("repositories_removed") or [])
    elif event == "pull_request" and action in PR_ACTIONS:
        repo = db.scalar(select(Repository).where(Repository.github_repo_id == payload["repository"]["id"]))
        if repo is None or not github.configured():
            return "ignored"
        if installation_id and repo.installation_id != installation_id:
            repo.installation_id = installation_id
        checks.queue_check(db, repo, payload["pull_request"]["head"]["sha"])
    else:
        return "ignored"
    return "processed"


@router.post("/github")
def github_webhook(
    db: DB,
    body: Annotated[bytes, Depends(raw_body)],
    signature: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
    delivery_id: Annotated[str | None, Header(alias="X-GitHub-Delivery", max_length=100)] = None,
    event: Annotated[str | None, Header(alias="X-GitHub-Event", max_length=100)] = None,
):
    """GitHub App webhook. Rejects unsigned or badly signed requests. A delivery that was already
    processed (same delivery ID, or same body replayed under a new ID) is acknowledged and skipped;
    a delivery that failed earlier is processed again when GitHub redelivers it."""
    secret = settings.github_webhook_secret.get_secret_value()
    if not secret:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Webhook secret is not configured")
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(expected, signature):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid webhook signature")
    if not delivery_id or not event:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Missing X-GitHub-Delivery or X-GitHub-Event")
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Body is not JSON") from None

    digest = hashlib.sha256(body).hexdigest()
    prior = db.scalars(select(WebhookDelivery).where(or_(WebhookDelivery.delivery_id == delivery_id,
                                                         WebhookDelivery.payload_sha256 == digest))).all()
    if any(p.status != "failed" for p in prior):
        return {"status": "duplicate"}
    record = next((p for p in prior if p.delivery_id == delivery_id), None)
    if record is None:
        record = WebhookDelivery(delivery_id=delivery_id, payload_sha256=digest, event=event,
                                 action=str(payload.get("action") or "")[:100] or None, status="failed", attempts=0)
        db.add(record)
    record.attempts += 1
    record.updated_at = func.now()
    try:
        db.commit()  # stays "failed" (= not done) unless handling below succeeds
    except IntegrityError:  # a concurrent copy of this delivery got in first
        db.rollback()
        return {"status": "duplicate"}

    try:
        with db.begin_nested():  # partial work is undone if handling fails
            outcome = handle(db, event, payload)
    except github.GitHubError as exc:
        record.error = str(exc)[:500]
        db.commit()
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "GitHub API call failed; redeliver to retry") from None
    except (KeyError, TypeError):
        record.error = "unexpected payload shape"
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Unexpected {event} payload") from None
    record.status, record.error = outcome, None
    db.commit()
    return {"status": outcome}
