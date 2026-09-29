from datetime import UTC, datetime

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models import AuditEvent, Base, PolicyException, Repository, User
from app.seed import seed


def test_migration_matches_models(engine):
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []


def test_seed_is_idempotent(db):
    seed(db)
    seed(db)
    assert db.scalar(select(func.count()).select_from(User).where(User.role == "admin")) == 1
    assert db.scalar(select(func.count()).select_from(Repository)) == 1


def test_audit_events_are_append_only(db):
    db.add(AuditEvent(event_type="test", object_type="test", object_id="1"))
    db.flush()
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("UPDATE audit_events SET event_type = 'tampered'"))


def test_exception_cannot_be_self_approved(db):
    seed(db)
    user_id = db.scalar(select(User.id))
    repo_id = db.scalar(select(Repository.id))
    db.add(PolicyException(
        fingerprint="f" * 64, repository_id=repo_id, reason="test", requested_by=user_id,
        approved_by=user_id, status="approved", expires_at=datetime.now(UTC),
    ))
    with pytest.raises(IntegrityError, match="no_self_approval"):
        db.flush()


def test_invalid_role_rejected_by_database(db):
    with pytest.raises(IntegrityError):
        db.execute(text("INSERT INTO users (github_user_id, name, role) VALUES (1, 'x', 'superuser')"))
