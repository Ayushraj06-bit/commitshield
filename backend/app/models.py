from datetime import datetime
from typing import Any, get_args

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.normalize.schema import Severity, Tool

ROLES = ("admin", "maintainer", "reviewer", "developer")
SEVERITIES = tuple(s.value for s in Severity)
CONFIDENCES = ("high", "medium", "low")
SOURCE_TOOLS = get_args(Tool)
SCAN_STATUSES = ("pending", "running", "completed", "failed", "superseded")
SCAN_TYPES = ("pull_request", "push", "manual")
FINDING_STATUSES = ("open", "excepted", "fixed")
OUTCOMES = ("PASS", "WARN", "BLOCK")
EXCEPTION_STATUSES = ("pending", "approved", "rejected", "revoked")
DELIVERY_STATUSES = ("processed", "ignored", "failed")


def enum(name: str, values: tuple[str, ...]) -> Enum:
    # VARCHAR + CHECK constraint: no Postgres ENUM types to fight in migrations.
    return Enum(*values, name=name, native_enum=False, create_constraint=True)


def json_col(default: str = "'{}'::jsonb"):
    return mapped_column(JSONB, server_default=text(default))


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True)}


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    github_user_id: Mapped[int] = mapped_column(BigInteger, unique=True)
    name: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(enum("user_role", ROLES), server_default="developer")
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Repository(Base):
    __tablename__ = "repositories"
    id: Mapped[int] = mapped_column(primary_key=True)
    github_repo_id: Mapped[int] = mapped_column(BigInteger, unique=True)
    full_name: Mapped[str] = mapped_column(String(255), unique=True)
    default_branch: Mapped[str] = mapped_column(String(255), server_default="main")
    settings_json: Mapped[dict[str, Any]] = json_col()
    ci_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)  # sha256; token shown once
    installation_id: Mapped[int | None] = mapped_column(BigInteger)  # GitHub App installation


class Scan(Base):
    __tablename__ = "scans"
    # Idempotency key for CI uploads; a superseded scan (re-run after a scanner failure) no longer holds it.
    __table_args__ = (Index("uq_scans_idempotency", "repository_id", "commit_sha", "scan_type", unique=True,
                            postgresql_where=text("status <> 'superseded'")),)
    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id"), index=True)
    commit_sha: Mapped[str] = mapped_column(String(40), index=True)
    scan_type: Mapped[str] = mapped_column(enum("scan_type", SCAN_TYPES))
    pr_number: Mapped[int | None]
    branch: Mapped[str] = mapped_column(String(255))
    base_branch: Mapped[str | None] = mapped_column(String(255))  # PR target branch
    payload_sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(enum("scan_status", SCAN_STATUSES), server_default="pending")
    started_at: Mapped[datetime] = mapped_column(server_default=func.now())
    completed_at: Mapped[datetime | None]
    tool_versions_json: Mapped[dict[str, Any]] = json_col()
    # {tool: {"stdout", "stderr"}}, redacted. Can be megabytes, so only the raw-output endpoint loads it.
    raw_outputs_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, deferred=True)


class Finding(Base):
    __tablename__ = "findings"
    # The unique index leads with scan_id, so it also serves scan_id lookups.
    __table_args__ = (UniqueConstraint("scan_id", "fingerprint"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)  # line-based: dedup within a scan
    track_key: Mapped[str] = mapped_column(String(64), index=True)  # content-based: follows moved code
    source_tool: Mapped[str] = mapped_column(enum("source_tool", SOURCE_TOOLS))
    rule_id: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(enum("finding_severity", SEVERITIES), index=True)
    original_severity: Mapped[str | None] = mapped_column(String(50))
    confidence: Mapped[str | None] = mapped_column(enum("finding_confidence", CONFIDENCES))
    file_path: Mapped[str | None] = mapped_column(String(1024))
    line_start: Mapped[int | None]
    ecosystem: Mapped[str | None] = mapped_column(String(50))
    package: Mapped[str | None] = mapped_column(String(255))
    package_version: Mapped[str | None] = mapped_column(String(100))
    advisory_id: Mapped[str | None] = mapped_column(String(100))
    fixed_version: Mapped[str | None] = mapped_column(String(100))
    message_redacted: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    snippet: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # {"start": n, "lines": [...]}, redacted
    reference_url: Mapped[str | None] = mapped_column(String(500))
    source_ids: Mapped[list[str]] = json_col("'[]'::jsonb")  # every raw scanner id merged into this finding
    status: Mapped[str] = mapped_column(enum("finding_status", FINDING_STATUSES), server_default="open")
    first_seen: Mapped[datetime] = mapped_column(server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(server_default=func.now())


class Policy(Base):
    __tablename__ = "policies"
    # The unique index leads with repository_id, so it also serves repository_id lookups.
    __table_args__ = (UniqueConstraint("repository_id", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id"))
    version: Mapped[int]
    policy_json: Mapped[dict[str, Any]] = mapped_column(JSONB)
    policy_hash: Mapped[str] = mapped_column(String(64))  # sha256 hex
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Decision(Base):
    __tablename__ = "decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True, unique=True)  # one decision per scan
    policy_name: Mapped[str] = mapped_column(String(50))
    policy_version: Mapped[int]
    policy_hash: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(enum("decision_outcome", OUTCOMES))
    decisive_rule: Mapped[str | None] = mapped_column(String(50))
    risk_score: Mapped[int] = mapped_column(server_default="0")
    reasons_json: Mapped[list[Any]] = json_col("'[]'::jsonb")
    counts_by_severity: Mapped[dict[str, Any]] = json_col()
    scanner_statuses: Mapped[list[Any]] = json_col("'[]'::jsonb")
    evaluated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class PolicyException(Base):
    __tablename__ = "exceptions"
    __table_args__ = (
        CheckConstraint("status <> 'approved' OR approved_by IS NOT NULL", name="approved_needs_approver"),
        CheckConstraint("approved_by IS NULL OR approved_by <> requested_by", name="no_self_approval"),
        CheckConstraint("required_approvals IN (1, 2)", name="approvals_range"),
        CheckConstraint("second_approver_id IS NULL OR (second_approver_id <> requested_by "
                        "AND second_approver_id <> approved_by)", name="second_approver_distinct"),
        CheckConstraint("status <> 'approved' OR required_approvals = 1 OR second_approver_id IS NOT NULL",
                        name="approved_has_enough_approvers"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    track_key: Mapped[str | None] = mapped_column(String(64), index=True)  # matches findings even after code moves
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id"), index=True)
    reason: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    approved_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(enum("exception_status", EXCEPTION_STATUSES), server_default="pending")
    summary: Mapped[str] = mapped_column(String(500), server_default="")  # rule + location at request time
    severity: Mapped[str] = mapped_column(String(20), server_default="unknown")  # of the finding, at request time
    required_approvals: Mapped[int] = mapped_column(server_default="1")  # 2 for high/critical
    second_approver_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    decided_at: Mapped[datetime | None]


class WebhookDelivery(Base):
    """One row per GitHub webhook delivery: duplicate/replay protection and retry state."""

    __tablename__ = "webhook_deliveries"
    id: Mapped[int] = mapped_column(primary_key=True)
    delivery_id: Mapped[str] = mapped_column(String(100), unique=True)  # X-GitHub-Delivery
    payload_sha256: Mapped[str] = mapped_column(String(64), index=True)
    event: Mapped[str] = mapped_column(String(100))
    action: Mapped[str | None] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(enum("delivery_status", DELIVERY_STATUSES))
    attempts: Mapped[int] = mapped_column(server_default="1")
    error: Mapped[str | None] = mapped_column(Text)
    received_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class RateLimitWindow(Base):
    """Request counts per (rule, client) per minute, shared by all API workers."""

    __tablename__ = "rate_limit_windows"
    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    window: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    count: Mapped[int]


class AuditEvent(Base):
    """Append-only: a DB trigger (see migration 0001) rejects UPDATE, DELETE and TRUNCATE."""

    __tablename__ = "audit_events"
    # For the audit page filters; event_type supports prefix matches (LIKE 'exception.%').
    __table_args__ = (Index("ix_audit_events_object", "object_type", "object_id"),
                      Index("ix_audit_events_actor_id", "actor_id"),
                      Index("ix_audit_events_event_type", "event_type", postgresql_ops={"event_type": "text_pattern_ops"}))
    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))  # NULL = system
    event_type: Mapped[str] = mapped_column(String(100))
    object_type: Mapped[str] = mapped_column(String(50))
    object_id: Mapped[str] = mapped_column(String(100))
    metadata_redacted: Mapped[dict[str, Any]] = json_col()
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
