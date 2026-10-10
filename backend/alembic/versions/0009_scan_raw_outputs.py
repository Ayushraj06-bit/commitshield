"""scans.raw_outputs_json: each scanner's stdout/stderr for the raw-output view

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Nullable: scans uploaded before this migration have no raw output.
    op.add_column("scans", sa.Column("raw_outputs_json", JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "raw_outputs_json")
