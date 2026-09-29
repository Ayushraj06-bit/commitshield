"""normalized finding fields: unknown severity, ecosystem, source_ids

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def _severity_check(values: str) -> None:
    op.drop_constraint("finding_severity", "findings", type_="check")
    op.create_check_constraint("finding_severity", "findings", f"severity IN ({values})")


def upgrade() -> None:
    _severity_check("'critical', 'high', 'medium', 'low', 'info', 'unknown'")
    op.add_column("findings", sa.Column("ecosystem", sa.String(50)))
    op.add_column("findings", sa.Column("source_ids", JSONB(), server_default=sa.text("'[]'::jsonb"), nullable=False))


def downgrade() -> None:
    op.drop_column("findings", "source_ids")
    op.drop_column("findings", "ecosystem")
    _severity_check("'critical', 'high', 'medium', 'low', 'info'")
