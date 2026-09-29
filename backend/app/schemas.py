"""Request/response models for the REST API."""

from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.normalize.schema import Severity, Tool
from app.engine import DecisionDoc
from app.policy import PolicyDocument

T = TypeVar("T")
Role = Literal["admin", "maintainer", "reviewer", "developer"]
Outcome = Literal["PASS", "WARN", "BLOCK"]
ScanType = Literal["pull_request", "push", "manual"]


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
    latest_scan_id: int | None = None
    latest_outcome: Outcome | None = None
    latest_risk_score: int | None = None
    latest_scan_at: datetime | None = None


class CITokenOut(BaseModel):
    repository_id: int
    token: str = Field(description="Shown once. Store it as the COMMITSHIELD_TOKEN repo secret.")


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


class FindingDetail(FindingOut):
    remediation: str | None
    source_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    repository_id: int
    repository: str
    commit_sha: str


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


class DashboardSummary(BaseModel):
    totals: dict[str, int]
    severity_trend: list[TrendPoint] = Field(description="Findings per day by severity, last 30 days (UTC)")
    outcomes_30d: dict[str, int]
    outcome_ratio_30d: dict[str, float]
    top_risky_repos: list[RiskyRepo] = Field(description="Ranked by risk score of each repo's latest scan")
