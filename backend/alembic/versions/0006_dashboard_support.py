"""dashboard support: finding snippets + reference links, superseded scans, exception metadata

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def _scan_status_check(values: str) -> None:
    op.drop_constraint("scan_status", "scans", type_="check")
    op.create_check_constraint("scan_status", "scans", f"status IN ({values})")


def upgrade() -> None:
    op.add_column("findings", sa.Column("snippet", JSONB()))
    op.add_column("findings", sa.Column("reference_url", sa.String(500)))

    # A re-run after a scanner failure supersedes the incomplete scan; the idempotency key only
    # applies to scans that are not superseded.
    op.alter_column("scans", "status", type_=sa.String(10))  # "superseded" is longer than any old status
    _scan_status_check("'pending', 'running', 'completed', 'failed', 'superseded'")
    op.drop_constraint("uq_scans_idempotency", "scans")
    op.create_index("uq_scans_idempotency", "scans", ["repository_id", "commit_sha", "scan_type"], unique=True,
                    postgresql_where=sa.text("status <> 'superseded'"))

    op.add_column("exceptions", sa.Column("summary", sa.String(500), server_default="", nullable=False))
    op.add_column("exceptions", sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"),
                                          nullable=False))
    op.add_column("exceptions", sa.Column("decided_at", sa.DateTime(timezone=True)))
    # High/critical findings need two approvers: the requester can be neither, and they must differ.
    op.add_column("exceptions", sa.Column("severity", sa.String(20), server_default="unknown", nullable=False))
    op.add_column("exceptions", sa.Column("required_approvals", sa.Integer, server_default="1", nullable=False))
    op.add_column("exceptions", sa.Column("second_approver_id", sa.Integer, sa.ForeignKey("users.id")))
    op.create_check_constraint("approvals_range", "exceptions", "required_approvals IN (1, 2)")
    op.create_check_constraint(
        "second_approver_distinct", "exceptions",
        "second_approver_id IS NULL OR (second_approver_id <> requested_by AND second_approver_id <> approved_by)")
    op.create_check_constraint(
        "approved_has_enough_approvers", "exceptions",
        "status <> 'approved' OR required_approvals = 1 OR second_approver_id IS NOT NULL")


def downgrade() -> None:
    for name in ("approved_has_enough_approvers", "second_approver_distinct", "approvals_range"):
        op.drop_constraint(name, "exceptions", type_="check")
    for column in ("second_approver_id", "required_approvals", "severity", "decided_at", "created_at", "summary"):
        op.drop_column("exceptions", column)
    op.execute("DELETE FROM decisions WHERE scan_id IN (SELECT id FROM scans WHERE status = 'superseded')")
    op.execute("DELETE FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE status = 'superseded')")
    op.execute("DELETE FROM scans WHERE status = 'superseded'")
    op.drop_index("uq_scans_idempotency", "scans")
    op.create_unique_constraint("uq_scans_idempotency", "scans", ["repository_id", "commit_sha", "scan_type"])
    _scan_status_check("'pending', 'running', 'completed', 'failed'")
    op.alter_column("scans", "status", type_=sa.String(9))
    op.drop_column("findings", "reference_url")
    op.drop_column("findings", "snippet")
