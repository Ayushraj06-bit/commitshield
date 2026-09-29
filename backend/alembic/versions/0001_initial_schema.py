"""initial schema

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def enum(name, *values):
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True)


def now():
    return sa.text("now()")


def jsonb(default="'{}'::jsonb"):
    return dict(type_=JSONB(), server_default=sa.text(default), nullable=False)


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("github_user_id", sa.BigInteger, nullable=False, unique=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("role", enum("user_role", "admin", "maintainer", "reviewer", "developer"),
                  server_default="developer", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=now(), nullable=False),
    )
    op.create_table(
        "repositories",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("github_repo_id", sa.BigInteger, nullable=False, unique=True),
        sa.Column("full_name", sa.String(255), nullable=False, unique=True),
        sa.Column("default_branch", sa.String(255), server_default="main", nullable=False),
        sa.Column("settings_json", **jsonb()),
    )
    op.create_table(
        "scans",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("repository_id", sa.Integer, sa.ForeignKey("repositories.id"), nullable=False),
        sa.Column("commit_sha", sa.String(40), nullable=False),
        sa.Column("pr_number", sa.Integer),
        sa.Column("branch", sa.String(255), nullable=False),
        sa.Column("status", enum("scan_status", "pending", "running", "completed", "failed"),
                  server_default="pending", nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=now(), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("tool_versions_json", **jsonb()),
    )
    op.create_index("ix_scans_repository_id", "scans", ["repository_id"])
    op.create_index("ix_scans_commit_sha", "scans", ["commit_sha"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("scan_id", sa.Integer, sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("source_tool", enum("source_tool", "semgrep", "gitleaks", "osv-scanner"), nullable=False),
        sa.Column("rule_id", sa.String(255), nullable=False),
        sa.Column("severity", enum("finding_severity", "critical", "high", "medium", "low", "info"),
                  nullable=False),
        sa.Column("original_severity", sa.String(50)),
        sa.Column("confidence", enum("finding_confidence", "high", "medium", "low")),
        sa.Column("file_path", sa.String(1024)),
        sa.Column("line_start", sa.Integer),
        sa.Column("package", sa.String(255)),
        sa.Column("package_version", sa.String(100)),
        sa.Column("advisory_id", sa.String(100)),
        sa.Column("fixed_version", sa.String(100)),
        sa.Column("message_redacted", sa.Text, nullable=False),
        sa.Column("remediation", sa.Text),
        sa.Column("status", enum("finding_status", "open", "excepted", "fixed"),
                  server_default="open", nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), server_default=now(), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), server_default=now(), nullable=False),
        sa.UniqueConstraint("scan_id", "fingerprint"),
    )
    op.create_index("ix_findings_fingerprint", "findings", ["fingerprint"])
    op.create_index("ix_findings_severity", "findings", ["severity"])

    op.create_table(
        "policies",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("repository_id", sa.Integer, sa.ForeignKey("repositories.id"), nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("policy_json", JSONB(), nullable=False),
        sa.Column("policy_hash", sa.String(64), nullable=False),
        sa.Column("created_by", sa.Integer, sa.ForeignKey("users.id")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=now(), nullable=False),
        sa.UniqueConstraint("repository_id", "version"),
    )
    op.create_table(
        "decisions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("scan_id", sa.Integer, sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("policy_version", sa.Integer, nullable=False),
        sa.Column("outcome", enum("decision_outcome", "PASS", "WARN", "BLOCK"), nullable=False),
        sa.Column("reasons_json", **jsonb("'[]'::jsonb")),
        sa.Column("counts_by_severity", **jsonb()),
        sa.Column("scanner_statuses", **jsonb()),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), server_default=now(), nullable=False),
    )
    op.create_index("ix_decisions_scan_id", "decisions", ["scan_id"])

    op.create_table(
        "exceptions",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("repository_id", sa.Integer, sa.ForeignKey("repositories.id"), nullable=False),
        sa.Column("reason", sa.Text, nullable=False),
        sa.Column("requested_by", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("approved_by", sa.Integer, sa.ForeignKey("users.id")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", enum("exception_status", "pending", "approved", "rejected", "revoked"),
                  server_default="pending", nullable=False),
        sa.CheckConstraint("status <> 'approved' OR approved_by IS NOT NULL", name="approved_needs_approver"),
        sa.CheckConstraint("approved_by IS NULL OR approved_by <> requested_by", name="no_self_approval"),
    )
    op.create_index("ix_exceptions_fingerprint", "exceptions", ["fingerprint"])
    op.create_index("ix_exceptions_repository_id", "exceptions", ["repository_id"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("actor_id", sa.Integer, sa.ForeignKey("users.id")),
        sa.Column("event_type", sa.String(100), nullable=False),
        sa.Column("object_type", sa.String(50), nullable=False),
        sa.Column("object_id", sa.String(100), nullable=False),
        sa.Column("metadata_redacted", **jsonb()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=now(), nullable=False),
    )
    op.execute("""
        CREATE FUNCTION audit_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_events is append-only';
        END $$;
        CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();
        CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
            FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only();
    """)


def downgrade() -> None:
    op.drop_table("audit_events")
    op.execute("DROP FUNCTION audit_events_append_only()")
    for table in ("exceptions", "decisions", "policies", "findings", "scans", "repositories", "users"):
        op.drop_table(table)
