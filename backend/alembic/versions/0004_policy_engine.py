"""policy engine: decision records policy name/hash and decisive rule; statuses become a list

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("decisions", sa.Column("policy_name", sa.String(50), server_default="strict", nullable=False))
    op.add_column("decisions", sa.Column("policy_hash", sa.String(64), server_default="", nullable=False))
    op.add_column("decisions", sa.Column("decisive_rule", sa.String(50)))
    op.alter_column("decisions", "policy_name", server_default=None)
    op.alter_column("decisions", "policy_hash", server_default=None)

    # Phase 3 rows: {tool: {...}} -> [{tool, ...}], and {effect, code, message} -> the new reason shape.
    op.execute("""
        UPDATE decisions SET scanner_statuses = COALESCE(
            (SELECT jsonb_agg(value || jsonb_build_object('tool', key) ORDER BY key)
             FROM jsonb_each(scanner_statuses)), '[]'::jsonb)
        WHERE jsonb_typeof(scanner_statuses) = 'object'
    """)
    op.execute("""
        UPDATE decisions SET reasons_json = COALESCE(
            (SELECT jsonb_agg(jsonb_build_object(
                'rule', r->>'code', 'effect', upper(r->>'effect'),
                'finding_ids', '[]'::jsonb, 'explanation', r->>'message') ORDER BY n)
             FROM jsonb_array_elements(reasons_json) WITH ORDINALITY AS t(r, n)), '[]'::jsonb)
        WHERE reasons_json -> 0 ? 'code'
    """)
    op.alter_column("decisions", "scanner_statuses", server_default=sa.text("'[]'::jsonb"))


def downgrade() -> None:
    op.alter_column("decisions", "scanner_statuses", server_default=sa.text("'{}'::jsonb"))
    for column in ("decisive_rule", "policy_hash", "policy_name"):
        op.drop_column("decisions", column)
