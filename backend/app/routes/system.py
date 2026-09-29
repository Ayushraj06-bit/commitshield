"""Audit trail, system status and retention."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from sqlalchemy import func, select

from app import github
from app.audit import audit
from app.auth import Admin, CurrentUser, Reviewer
from app.config import settings
from app.db import DB
from app.models import AuditEvent, Scan, User, WebhookDelivery
from app.queries import PageParams, paginate
from app.retention import purge
from app.schemas import AuditEventOut, Page, RetentionResult, ScannerSeen, SystemStatus

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/audit-events", response_model=Page[AuditEventOut])
def list_audit_events(
    db: DB, user: Reviewer, params: PageParams,
    event_type: str | None = None, object_type: str | None = None, object_id: str | None = None,
    actor_id: int | None = None,
):
    """Append-only audit trail, newest first. `event_type` matches a prefix (e.g. `exception.`)."""
    stmt = (select(AuditEvent, User.name).outerjoin(User, User.id == AuditEvent.actor_id)
            .order_by(AuditEvent.id.desc()))
    if event_type:
        stmt = stmt.where(AuditEvent.event_type.startswith(event_type, autoescape=True))
    if object_type:
        stmt = stmt.where(AuditEvent.object_type == object_type)
    if object_id:
        stmt = stmt.where(AuditEvent.object_id == object_id)
    if actor_id is not None:
        stmt = stmt.where(AuditEvent.actor_id == actor_id)
    return paginate(db, stmt, params, lambda r: AuditEventOut(
        id=r.AuditEvent.id, actor_id=r.AuditEvent.actor_id, actor_name=r.name, event_type=r.AuditEvent.event_type,
        object_type=r.AuditEvent.object_type, object_id=r.AuditEvent.object_id,
        metadata=r.AuditEvent.metadata_redacted, created_at=r.AuditEvent.created_at))


@router.get("/system/status", response_model=SystemStatus)
def system_status(db: DB, user: CurrentUser):
    """Integrations and the scanner versions actually seen in recent CI runs."""
    seen: dict[str, ScannerSeen] = {}
    for scan in db.scalars(select(Scan).where(Scan.status != "superseded")
                           .order_by(Scan.started_at.desc()).limit(50)):
        for tool, info in (scan.tool_versions_json or {}).items():
            if tool not in seen and isinstance(info, dict):
                seen[tool] = ScannerSeen(tool=tool, version=str(info.get("version", "?")), source=info.get("image"),
                                         last_seen=scan.started_at)
    since = datetime.now(UTC) - timedelta(days=7)
    deliveries = dict(db.execute(select(WebhookDelivery.status, func.count())
                                 .where(WebhookDelivery.received_at >= since)
                                 .group_by(WebhookDelivery.status)).all())
    return SystemStatus(
        api_version=_api_version(),
        database="ok",
        github_app_configured=github.configured(),
        webhook_configured=bool(settings.github_webhook_secret.get_secret_value()),
        oauth_configured=bool(settings.github_client_id),
        default_retention_days=settings.retention_days,
        scanners=sorted(seen.values(), key=lambda s: s.tool),
        webhook_deliveries_7d={s: deliveries.get(s, 0) for s in ("processed", "ignored", "failed")},
    )


def _api_version() -> str:
    from app.main import app  # late import: main imports this module

    return app.version


@router.post("/system/retention/run", response_model=RetentionResult)
def run_retention(db: DB, admin: Admin):
    """Delete scan history older than each repository's retention period (latest scan always kept).
    Audit events are never deleted."""
    scans, findings = purge(db, datetime.now(UTC))
    audit(db, admin.id, "retention.purged", "system", "retention", scans_deleted=scans, findings_deleted=findings)
    db.commit()
    return RetentionResult(scans_deleted=scans, findings_deleted=findings)
