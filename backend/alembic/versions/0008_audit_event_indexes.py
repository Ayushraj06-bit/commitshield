"""audit_events indexes for the audit page filters (object, actor, event-type prefix)

Revision ID: 0008
Revises: 0007
"""

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_audit_events_object", "audit_events", ["object_type", "object_id"])
    op.create_index("ix_audit_events_actor_id", "audit_events", ["actor_id"])
    # text_pattern_ops lets `event_type LIKE 'exception.%'` (the prefix filter) use the index in any collation.
    op.create_index("ix_audit_events_event_type", "audit_events", ["event_type"],
                    postgresql_ops={"event_type": "text_pattern_ops"})


def downgrade() -> None:
    op.drop_index("ix_audit_events_event_type", "audit_events")
    op.drop_index("ix_audit_events_actor_id", "audit_events")
    op.drop_index("ix_audit_events_object", "audit_events")
