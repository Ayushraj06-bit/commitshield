"""CI ingestion: per-repo CI token, scan type + idempotency key, payload hash, risk score

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("repositories", sa.Column("ci_token_hash", sa.String(64)))
    op.create_unique_constraint("repositories_ci_token_hash_key", "repositories", ["ci_token_hash"])

    # Temporary server defaults backfill any existing rows, then are dropped.
    op.add_column("scans", sa.Column(
        "scan_type",
        sa.Enum("pull_request", "push", "manual", name="scan_type", native_enum=False, create_constraint=True),
        server_default="manual", nullable=False,
    ))
    op.add_column("scans", sa.Column("base_branch", sa.String(255)))
    op.add_column("scans", sa.Column("payload_sha256", sa.String(64), server_default="", nullable=False))
    op.alter_column("scans", "scan_type", server_default=None)
    op.alter_column("scans", "payload_sha256", server_default=None)
    op.create_unique_constraint("uq_scans_idempotency", "scans", ["repository_id", "commit_sha", "scan_type"])

    op.add_column("decisions", sa.Column("risk_score", sa.Integer, server_default="0", nullable=False))
    op.drop_index("ix_decisions_scan_id", "decisions")
    op.create_index("ix_decisions_scan_id", "decisions", ["scan_id"], unique=True)  # one decision per scan


def downgrade() -> None:
    op.drop_index("ix_decisions_scan_id", "decisions")
    op.create_index("ix_decisions_scan_id", "decisions", ["scan_id"])
    op.drop_column("decisions", "risk_score")
    op.drop_constraint("uq_scans_idempotency", "scans")
    for column in ("payload_sha256", "base_branch", "scan_type"):
        op.drop_column("scans", column)
    op.drop_constraint("repositories_ci_token_hash_key", "repositories")
    op.drop_column("repositories", "ci_token_hash")
