"""Scan history retention. Audit events are append-only and are never purged."""

from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Decision, Finding, RateLimitWindow, Repository, Scan


def retention_days(repo: Repository) -> int:
    return (repo.settings_json or {}).get("retention_days") or settings.retention_days


def purge(db: Session, now: datetime) -> tuple[int, int]:
    """Delete scans (with their findings and decisions) older than each repository's retention period.
    The most recent scan of every repository is always kept. Returns (scans, findings) deleted."""
    scans_deleted = findings_deleted = 0
    for repo in db.scalars(select(Repository)):
        latest = db.scalar(select(func.max(Scan.id)).where(Scan.repository_id == repo.id))
        expired = db.scalars(select(Scan.id).where(
            Scan.repository_id == repo.id, Scan.id != latest,
            Scan.started_at < now - timedelta(days=retention_days(repo)))).all()
        if expired:
            findings_deleted += db.execute(delete(Finding).where(Finding.scan_id.in_(expired))).rowcount
            db.execute(delete(Decision).where(Decision.scan_id.in_(expired)))
            scans_deleted += db.execute(delete(Scan).where(Scan.id.in_(expired))).rowcount
    # Rate-limit counters older than a few minutes are useless.
    db.execute(delete(RateLimitWindow).where(RateLimitWindow.window < int(now.timestamp() // 60) - 5))
    return scans_deleted, findings_deleted
