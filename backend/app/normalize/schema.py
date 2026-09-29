import hashlib
import json
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.redact import redact

MAX_TEXT_CHARS = 2000
MAX_SNIPPET_LINES = 12
MAX_SNIPPET_LINE_CHARS = 300

Tool = Literal["semgrep", "gitleaks", "osv-scanner"]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


SEVERITY_RANK = {s: rank for rank, s in enumerate(reversed(Severity))}  # unknown=0 ... critical=5


class ScannerOutputError(ValueError):
    """Scanner output was rejected. The message never echoes raw input (it may hold secrets)."""


def fingerprint(*parts: str | int | None) -> str:
    # JSON array encoding keeps parts unambiguous ("a|b" + "c" never equals "a" + "b|c").
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def clean_path(path: str) -> str:
    """Repo-relative POSIX path, without the scanner container's mount prefix."""
    path = path.replace("\\", "/")
    for prefix in ("/src/", "./"):
        path = path.removeprefix(prefix)
    return path


class Snippet(BaseModel):
    """A few lines of code around a finding, captured on the CI runner. Always redacted and size-capped."""

    start: int = Field(ge=1)
    lines: list[str] = Field(max_length=MAX_SNIPPET_LINES)

    @field_validator("lines")
    @classmethod
    def _redact_lines(cls, lines: list[str]) -> list[str]:
        return [redact(line)[:MAX_SNIPPET_LINE_CHARS] for line in lines]


def snippet_from(context: object) -> "Snippet | None":
    """Parse the runner's optional {"start", "lines"} context; anything malformed is dropped, not fatal."""
    try:
        return Snippet.model_validate(context) if context else None
    except ValueError:
        return None


class NormalizedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    tool: Tool
    rule_id: str = Field(min_length=1, max_length=255)
    severity: Severity
    original_severity: str | None = Field(default=None, max_length=50)
    confidence: Literal["high", "medium", "low"] | None = None
    file_path: str | None = Field(default=None, max_length=1024)
    line_start: int | None = Field(default=None, ge=1)
    ecosystem: str | None = Field(default=None, max_length=50)
    package: str | None = Field(default=None, max_length=255)
    package_version: str | None = Field(default=None, max_length=100)
    advisory_id: str | None = Field(default=None, max_length=100)
    fixed_version: str | None = Field(default=None, max_length=100)
    message_redacted: str
    remediation: str | None = None
    reference_url: str | None = Field(default=None, max_length=500, pattern=r"^https://")
    snippet: Snippet | None = None
    source_ids: list[str] = Field(min_length=1)

    @field_validator("message_redacted", "remediation")
    @classmethod
    def _redact_text(cls, value: str | None) -> str | None:
        # Every free-text field passes through redaction, whichever adapter built it.
        return None if value is None else redact(value)[:MAX_TEXT_CHARS]
