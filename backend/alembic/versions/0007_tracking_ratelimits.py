"""line-drift-tolerant tracking keys; shared (database) rate-limit windows

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # track_key follows a finding when its code moves (content-based); the fingerprint stays line-based for dedup.
    op.add_column("findings", sa.Column("track_key", sa.String(64), server_default="", nullable=False))
    op.execute("UPDATE findings SET track_key = fingerprint")
    op.alter_column("findings", "track_key", server_default=None)
    op.create_index("ix_findings_track_key", "findings", ["track_key"])
    op.add_column("exceptions", sa.Column("track_key", sa.String(64)))
    op.execute("UPDATE exceptions SET track_key = fingerprint")
    op.create_index("ix_exceptions_track_key", "exceptions", ["track_key"])

    # One row per (rule, client, minute): shared by every API worker.
    op.create_table(
        "rate_limit_windows",
        sa.Column("key", sa.String(200), primary_key=True),
        sa.Column("window", sa.BigInteger, primary_key=True),
        sa.Column("count", sa.Integer, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("rate_limit_windows")
    op.drop_index("ix_exceptions_track_key", "exceptions")
    op.drop_column("exceptions", "track_key")
    op.drop_index("ix_findings_track_key", "findings")
    op.drop_column("findings", "track_key")
