"""Request/response models for the REST API."""

from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.normalize.schema import Severity, Tool
from app.engine import DecisionDoc
from app.policy import PolicyDocument

T = TypeVar("T")
Role = Literal["admin", "maintainer", "reviewer", "developer"]
Outcome = Literal["PASS", "WARN", "BLOCK"]
ScanType = Literal["pull_request", "push", "manual"]
MAX_LOG_CHARS = 64 * 1024  # stderr / failed-run stdout kept per scanner


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


# --- CI upload ----------------------------------------------------------------


class ScannerRun(BaseModel):
    version: str = Field(max_length=50)
    image: str = Field(max_length=300)
    exit_code: int
    status: Literal["ok", "failed"]
    rules_sha256: dict[str, str] = Field(default={}, description="Hash of each rule set Semgrep ran")
    duration_s: float | None = None
    stdout: str | None = Field(default=None, description="A failed run's output (ok runs send theirs in `results`)")
    stderr: str | None = Field(default=None, description="What the scanner wrote to stderr")

    @field_validator("stdout", "stderr")
    @classmethod
    def _keep_tail(cls, value: str | None) -> str | None:
        # Keep the end (where errors are) instead of rejecting a whole upload over a chatty scanner.
        return value[-MAX_LOG_CHARS:] if value else value


class Manifest(BaseModel):
    scanners: dict[Tool, ScannerRun]


class UploadPayload(BaseModel):
    """What CI sends: scan context, run_scanners.py's manifest, and each scanner's raw JSON output."""

    model_config = ConfigDict(extra="forbid")

    repository: str = Field(max_length=255, examples=["commitshield-demo/demo-repo"])
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    scan_type: ScanType
    branch: str = Field(min_length=1, max_length=255)
    base_branch: str | None = Field(default=None, max_length=255, description="PR target branch")
    pr_number: int | None = Field(default=None, ge=1)
    manifest: Manifest
    results: dict[Tool, Any] = Field(default={}, description="Raw scanner JSON keyed by tool name")

    @model_validator(mode="after")
    def _pr_fields(self):
        if self.scan_type == "pull_request" and (self.pr_number is None or not self.base_branch):
            raise ValueError("pull_request scans need pr_number and base_branch")
        return self


class UploadResult(BaseModel):
    scan_id: int
    created: bool
    finding_count: int
    check_run: Literal["published", "not_configured", "not_installed", "failed"] = Field(
        description="What happened to the CommitShield check run; failures never fail the upload")
    notifications: dict[str, str] = Field(default={}, description="pr_comment / slack: sent, skipped or failed")
    decision: DecisionDoc


# --- users & auth -------------------------------------------------------------


class UserOut(ORM):
    id: int
    github_user_id: int
    name: str
    role: Role
    created_at: datetime


class RoleUpdate(BaseModel):
    role: Role


# --- repositories & policy ----------------------------------------------------


class RepositoryCreate(BaseModel):
    github_repo_id: int = Field(ge=1)
    full_name: str = Field(pattern=r"^[\w.-]+/[\w.-]+$", max_length=255)
    default_branch: str = Field(default="main", min_length=1, max_length=255)


class RepositoryOut(BaseModel):
    id: int
    github_repo_id: int
    full_name: str
    default_branch: str
    has_ci_token: bool
    app_installed: bool = False
    retention_days: int | None = Field(default=None, description="None = the system default")
    latest_scan_id: int | None = None
    latest_outcome: Outcome | None = None
    latest_risk_score: int | None = None
    latest_scan_at: datetime | None = None


class CITokenOut(BaseModel):
    repository_id: int
    token: str = Field(description="Shown once. For local uploads (COMMITSHIELD_TOKEN); CI uses GitHub OIDC.")


class PolicyOut(BaseModel):
    repository_id: int
    version: int = Field(description="0 = the built-in strict template (no policy saved yet)")
    is_default: bool
    policy_hash: str
    policy: PolicyDocument
    policy_yaml: str
    created_by: int | None = None
    created_at: datetime | None = None


class PolicyTemplate(BaseModel):
    name: str
    policy_hash: str
    policy: PolicyDocument
    policy_yaml: str


# --- scans & findings ---------------------------------------------------------


class ScanOut(BaseModel):
    id: int
    repository_id: int
    commit_sha: str
    scan_type: ScanType
    branch: str
    base_branch: str | None
    pr_number: int | None
    status: str
    started_at: datetime
    completed_at: datetime | None
    outcome: Outcome | None
    risk_score: int | None


class ScanDetail(ScanOut):
    repository: str
    tool_versions: dict[str, Any]
    finding_count: int
    decision: DecisionDoc | None


class RawScannerOutput(BaseModel):
    tool: Tool
    status: Literal["ok", "failed", "missing", "invalid"]
    exit_code: int | None
    stdout: str | None = Field(description="The scanner JSON as CI uploaded it (or a failed run's output), "
                                           "with secret-looking values masked")
    stderr: str | None


class FindingOut(ORM):
    id: int
    scan_id: int
    fingerprint: str
    source_tool: Tool
    rule_id: str
    severity: Severity
    original_severity: str | None
    confidence: str | None
    file_path: str | None
    line_start: int | None
    ecosystem: str | None
    package: str | None
    package_version: str | None
    advisory_id: str | None
    fixed_version: str | None
    message_redacted: str
    status: str


class Snippet(BaseModel):
    start: int
    lines: list[str]


class FindingDetail(FindingOut):
    remediation: str | None
    reference_url: str | None
    snippet: Snippet | None = Field(description="Code around the finding, captured in CI, secrets masked")
    source_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    repository_id: int
    repository: str
    commit_sha: str
    exception: "ExceptionOut | None" = Field(default=None, description="Latest exception for this fingerprint")


# --- exceptions & audit -------------------------------------------------------


class ExceptionCreate(BaseModel):
    reason: str = Field(min_length=10, max_length=1000)
    expires_at: datetime = Field(description="Must be in the future and at most 90 days away")


class ExceptionOut(BaseModel):
    id: int
    fingerprint: str
    repository_id: int
    summary: str
    reason: str
    severity: str
    status: Literal["pending", "approved", "rejected", "revoked"]
    state: Literal["pending", "awaiting_second_approval", "active", "expired", "rejected", "revoked"]
    active: bool = Field(description="approved and not yet expired: the policy engine applies it")
    required_approvals: int = Field(description="2 for high/critical findings")
    approvals: int
    requested_by: int
    requested_by_name: str
    approved_by: int | None
    approved_by_name: str | None
    second_approver_id: int | None
    second_approver_name: str | None
    expires_at: datetime
    created_at: datetime
    decided_at: datetime | None


class AuditEventOut(BaseModel):
    id: int
    actor_id: int | None
    actor_name: str | None = Field(description="None = system (CI, webhooks)")
    event_type: str
    object_type: str
    object_id: str
    metadata: dict[str, Any]
    created_at: datetime


# --- policy versions ----------------------------------------------------------


class PolicyVersion(BaseModel):
    version: int
    name: str
    policy_hash: str
    policy_yaml: str
    created_by_name: str | None
    created_at: datetime | None


class PolicyValidation(BaseModel):
    valid: bool
    policy_hash: str | None = None
    errors: list[dict[str, Any]] = []


class PolicySummary(BaseModel):
    repository_id: int
    name: str
    version: int
    is_default: bool
    policy_hash: str
    protected_branches: list[str]
    fail_open: bool
    exceptions_can_waive: list[str]
    actions: dict[str, dict[str, str]]


# --- settings & system --------------------------------------------------------


class RepositorySettings(BaseModel):
    retention_days: int | None = Field(ge=7, le=3650, description="None = use the system default")


class RetentionResult(BaseModel):
    scans_deleted: int
    findings_deleted: int


class ScannerSeen(BaseModel):
    tool: str
    version: str
    source: str | None
    last_seen: datetime


class SystemStatus(BaseModel):
    api_version: str
    database: Literal["ok"]
    github_app_configured: bool
    webhook_configured: bool
    oauth_configured: bool
    default_retention_days: int
    scanners: list[ScannerSeen] = Field(description="Versions reported by the most recent scans")
    webhook_deliveries_7d: dict[str, int]


# --- dashboard ----------------------------------------------------------------


class TrendPoint(BaseModel):
    date: str
    counts: dict[str, int]


class RiskyRepo(BaseModel):
    repository_id: int
    full_name: str
    scan_id: int
    outcome: Outcome
    risk_score: int


class Totals(BaseModel):
    repositories: int
    scans: int
    scans_30d: int
    blocked_prs: int = Field(description="Pull requests whose latest scan is BLOCK")
    open_criticals: int = Field(description="Open critical findings in each repository's latest scan")
    open_findings: int
    pass_rate_30d: float = Field(description="PASS decisions / all decisions, last 30 days")


class RecentScan(ScanOut):
    repository: str


class DashboardSummary(BaseModel):
    totals: Totals
    recent_scans: list[RecentScan]
    severity_trend: list[TrendPoint] = Field(description="Findings per day by severity, last 30 days (UTC)")
    outcomes_30d: dict[str, int]
    outcome_ratio_30d: dict[str, float]
    top_risky_repos: list[RiskyRepo] = Field(description="Ranked by risk score of each repo's latest scan")


FindingDetail.model_rebuild()
