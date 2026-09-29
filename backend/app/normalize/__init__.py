"""Raw scanner output -> validated, redacted, deduplicated NormalizedFinding list."""

from pydantic import ValidationError

from app.normalize import gitleaks, osv, semgrep
from app.normalize.schema import SEVERITY_RANK, NormalizedFinding, ScannerOutputError

MAX_PAYLOAD_BYTES = 10 * 1024 * 1024

ADAPTERS = {"semgrep": semgrep.parse, "gitleaks": gitleaks.parse, "osv-scanner": osv.parse}


def normalize(tool: str, data: bytes, repo: str, max_bytes: int = MAX_PAYLOAD_BYTES) -> list[NormalizedFinding]:
    if tool not in ADAPTERS:
        raise ScannerOutputError(f"unknown scanner {tool[:50]!r}")
    if len(data) > max_bytes:
        raise ScannerOutputError(f"{tool} output is {len(data)} bytes; limit is {max_bytes}")
    try:
        findings = ADAPTERS[tool](data, repo)
    except ValidationError as exc:
        # Report locations and error types only; pydantic's own message includes input values.
        where = "; ".join(f"{'.'.join(map(str, e['loc'])) or '<root>'}: {e['type']}" for e in exc.errors()[:5])
        raise ScannerOutputError(f"{tool} output rejected: {where}") from None
    return dedupe(findings)


def dedupe(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Merge findings by exact fingerprint only, keeping every source id and the highest severity."""
    merged: dict[str, NormalizedFinding] = {}
    for finding in findings:
        kept = merged.get(finding.fingerprint)
        if kept is None:
            merged[finding.fingerprint] = finding.model_copy(deep=True)
            continue
        kept.source_ids += [s for s in finding.source_ids if s not in kept.source_ids]
        if SEVERITY_RANK[finding.severity] > SEVERITY_RANK[kept.severity]:
            kept.severity, kept.original_severity = finding.severity, finding.original_severity
    return list(merged.values())
