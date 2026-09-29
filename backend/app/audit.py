from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditEvent
from app.redact import redact_obj


def audit(db: Session, actor_id: int | None, event_type: str, object_type: str, object_id: Any, **metadata: Any) -> None:
    """Record a write action. Commits with the caller's transaction, so the event exists iff the write does."""
    db.add(AuditEvent(actor_id=actor_id, event_type=event_type, object_type=object_type,
                      object_id=str(object_id), metadata_redacted=redact_obj(metadata)))
