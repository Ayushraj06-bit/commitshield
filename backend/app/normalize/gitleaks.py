"""Gitleaks `--report-format json` output -> NormalizedFinding. The raw secret never leaves this module."""

from pydantic import BaseModel, Field, TypeAdapter

from app.normalize.schema import NormalizedFinding, Severity, clean_path, fingerprint, snippet_from, track_key
from app.redact import mask

TOOL = "gitleaks"
RULES_URL = "https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml"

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
    CommitShieldContext: dict | None = None  # added (already masked) by run_scanners.py on the runner


_Report = TypeAdapter(list[_Leak])


def _mask_context(context: dict | None, secret: str) -> dict | None:
    """Mask the exact secret in snippet lines too; generic redaction only knows common token formats."""
    if not context or not secret or not isinstance(context.get("lines"), list):
        return context
    return {**context, "lines": [str(line).replace(secret, mask(secret)) for line in context["lines"]]}


def parse(data: bytes, repo: str) -> list[NormalizedFinding]:
    findings = []
    for leak in _Report.validate_json(data):
        path = clean_path(leak.File)
        # Gitleaks has no severity. Provider rules match an exact token format -> critical;
        # generic entropy rules are noisier -> high. Mapping is fixed, not learned.
        generic = leak.RuleID.startswith("generic")
        snippet = snippet_from(_mask_context(leak.CommitShieldContext, leak.Secret))
        fp = fingerprint(TOOL, leak.RuleID, repo, path, leak.StartLine)
        findings.append(
            NormalizedFinding(
                fingerprint=fp,
                track_key=track_key(TOOL, leak.RuleID, repo, path, leak.StartLine, snippet, fp),
                tool=TOOL,
                rule_id=leak.RuleID,
                severity=Severity.HIGH if generic else Severity.CRITICAL,
                confidence="medium" if generic else "high",
                file_path=path,
                line_start=leak.StartLine,
                message_redacted=f"{(leak.Description or leak.RuleID).rstrip('.')}. Secret: {mask(leak.Secret)}",
                remediation=REMEDIATION,
                reference_url=RULES_URL,
                snippet=snippet,
                source_ids=[leak.Fingerprint],
            )
        )
    return findings
