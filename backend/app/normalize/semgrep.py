"""Semgrep `--json` output -> NormalizedFinding."""

from typing import Any

from pydantic import BaseModel, Field

from app.normalize.schema import NormalizedFinding, Severity, clean_path, fingerprint, snippet_from, track_key

TOOL = "semgrep"
LOCAL_RULE_NAMESPACE = "commitshield."  # every rule in scanners/semgrep/ has an ID starting with this

SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}


class _Position(BaseModel):
    line: int = Field(ge=1)
    col: int = 0


class _Extra(BaseModel):
    message: str
    severity: str
    metadata: dict[str, Any] = {}
    fix: str | None = None
    commitshield_context: dict[str, Any] | None = None  # added by run_scanners.py on the runner


class _Result(BaseModel):
    check_id: str
    path: str
    start: _Position
    extra: _Extra


class _Output(BaseModel):
    results: list[_Result]


def rule_id(check_id: str) -> str:
    """Semgrep prefixes local rule IDs with their config directory ("rules.", "home.runner.work...");
    strip it so our rules keep one stable ID, and fingerprint, wherever the scanner ran."""
    at = check_id.rfind(LOCAL_RULE_NAMESPACE)  # last: the vendored dir itself is named ".commitshield"
    return check_id[at:] if at > 0 and check_id[at - 1] == "." else check_id


def parse(data: bytes, repo: str) -> list[NormalizedFinding]:
    findings = []
    for r in _Output.model_validate_json(data).results:
        r.check_id = rule_id(r.check_id)
        path = clean_path(r.path)
        confidence = str(r.extra.metadata.get("confidence", "")).lower()
        refs = r.extra.metadata.get("references")
        ref = refs[0] if isinstance(refs, list) and refs else refs if isinstance(refs, str) else None
        snippet = snippet_from(r.extra.commitshield_context)
        fp = fingerprint(TOOL, r.check_id, repo, path, r.start.line)
        link = next((u for u in (r.extra.metadata.get("source"), ref) if isinstance(u, str) and u.startswith("https://")),
                    None)
        findings.append(
            NormalizedFinding(
                fingerprint=fp,
                track_key=track_key(TOOL, r.check_id, repo, path, r.start.line, snippet, fp),
                tool=TOOL,
                rule_id=r.check_id,
                severity=SEVERITY.get(r.extra.severity.upper(), Severity.UNKNOWN),
                original_severity=r.extra.severity,
                confidence=confidence if confidence in ("high", "medium", "low") else None,
                file_path=path,
                line_start=r.start.line,
                message_redacted=r.extra.message,
                remediation=" ".join(
                    part
                    for part in (
                        r.extra.fix and f"Autofix: replace the flagged code with `{r.extra.fix}`.",
                        ref and f"Reference: {ref}",
                    )
                    if part
                )
                or None,
                reference_url=link[:500] if link else None,
                snippet=snippet,
                source_ids=[f"{r.check_id}@{path}:{r.start.line}:{r.start.col}"],
            )
        )
    return findings
