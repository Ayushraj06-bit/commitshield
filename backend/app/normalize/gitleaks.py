"""Gitleaks `--report-format json` output -> NormalizedFinding. The raw secret never leaves this module."""

from pydantic import BaseModel, Field, TypeAdapter

from app.normalize.schema import NormalizedFinding, Severity, clean_path, fingerprint
from app.redact import mask

TOOL = "gitleaks"

REMEDIATION = (
    "Revoke and rotate this credential now (it is already exposed), remove it from the code "
    "and git history, and load it from a secret manager or environment variable."
)


class _Leak(BaseModel):
    RuleID: str
    Description: str = ""
    File: str
    StartLine: int = Field(ge=1)
    Secret: str
    Fingerprint: str


_Report = TypeAdapter(list[_Leak])


def parse(data: bytes, repo: str) -> list[NormalizedFinding]:
    findings = []
    for leak in _Report.validate_json(data):
        path = clean_path(leak.File)
        # Gitleaks has no severity. Provider rules match an exact token format -> critical;
        # generic entropy rules are noisier -> high. Mapping is fixed, not learned.
        generic = leak.RuleID.startswith("generic")
        findings.append(
            NormalizedFinding(
                fingerprint=fingerprint(TOOL, leak.RuleID, repo, path, leak.StartLine),
                tool=TOOL,
                rule_id=leak.RuleID,
                severity=Severity.HIGH if generic else Severity.CRITICAL,
                confidence="medium" if generic else "high",
                file_path=path,
                line_start=leak.StartLine,
                message_redacted=f"{(leak.Description or leak.RuleID).rstrip('.')}. Secret: {mask(leak.Secret)}",
                remediation=REMEDIATION,
                source_ids=[leak.Fingerprint],
            )
        )
    return findings
