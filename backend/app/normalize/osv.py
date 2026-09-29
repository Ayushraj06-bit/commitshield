"""OSV-Scanner v2 `--format json` output -> NormalizedFinding (one per package + advisory group)."""

import re
from typing import Any

from pydantic import BaseModel, Field

from app.normalize.schema import SEVERITY_RANK, NormalizedFinding, Severity, clean_path, fingerprint

TOOL = "osv-scanner"

GHSA_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class _Package(BaseModel):
    name: str
    version: str
    ecosystem: str


class _AffectedPackage(BaseModel):
    name: str = ""


class _Range(BaseModel):
    events: list[dict[str, str]] = []


class _Affected(BaseModel):
    package: _AffectedPackage = _AffectedPackage()
    ranges: list[_Range] = []


class _Vuln(BaseModel):
    id: str
    summary: str = ""
    aliases: list[str] = []
    affected: list[_Affected] = []
    database_specific: dict[str, Any] = {}


class _Group(BaseModel):
    ids: list[str] = Field(min_length=1)
    aliases: list[str] = []
    max_severity: str = ""


class _PackageResult(BaseModel):
    package: _Package
    vulnerabilities: list[_Vuln] = []
    groups: list[_Group] = []


class _Source(BaseModel):
    path: str


class _Result(BaseModel):
    source: _Source
    packages: list[_PackageResult] = []


class _Output(BaseModel):
    results: list[_Result]


def _cvss_band(score: str) -> Severity | None:
    """CVSS base score bands (FIRST CVSS v3.1 qualitative scale)."""
    try:
        value = float(score)
    except ValueError:
        return None
    if value >= 9.0:
        return Severity.CRITICAL
    if value >= 7.0:
        return Severity.HIGH
    if value >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if value > 0 else Severity.INFO


def _severity(group: _Group, members: list[_Vuln]) -> tuple[Severity, str | None]:
    if band := _cvss_band(group.max_severity):
        return band, group.max_severity
    labels = [str(v.database_specific.get("severity", "")).upper() for v in members]
    known = [(GHSA_SEVERITY[label], label) for label in labels if label in GHSA_SEVERITY]
    if known:
        return max(known, key=lambda pair: SEVERITY_RANK[pair[0]])
    return Severity.UNKNOWN, None


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version))


def _lowest_fix_above(current: str, fixed: list[str]) -> str | None:
    # ponytail: numeric-only compare, ignores pre-release tags; use packaging/semver per ecosystem if that bites.
    newer = sorted({f for f in fixed if _version_key(f) > _version_key(current)}, key=_version_key)
    return newer[0] if newer else None


def parse(data: bytes, repo: str) -> list[NormalizedFinding]:
    findings = []
    for result in _Output.model_validate_json(data).results:
        path = clean_path(result.source.path)
        for entry in result.packages:
            pkg = entry.package
            vulns = {v.id: v for v in entry.vulnerabilities}
            groups = entry.groups or [_Group(ids=[v.id], aliases=v.aliases) for v in entry.vulnerabilities]
            for group in groups:
                members = [vulns[i] for i in group.ids if i in vulns]
                advisory = sorted(group.ids)[0]  # stable choice, so the fingerprint is stable
                severity, original = _severity(group, members)
                fixed = _lowest_fix_above(pkg.version, [
                    event["fixed"]
                    for v in members
                    for affected in v.affected
                    if affected.package.name.lower() == pkg.name.lower()
                    for rng in affected.ranges
                    for event in rng.events
                    if "fixed" in event
                ])
                summary = next((v.summary for v in members if v.summary), advisory)
                findings.append(
                    NormalizedFinding(
                        fingerprint=fingerprint(TOOL, pkg.ecosystem, pkg.name, advisory),
                        tool=TOOL,
                        rule_id=advisory,
                        severity=severity,
                        original_severity=original,
                        file_path=path,
                        ecosystem=pkg.ecosystem,
                        package=pkg.name,
                        package_version=pkg.version,
                        advisory_id=advisory,
                        fixed_version=fixed,
                        message_redacted=f"{pkg.name} {pkg.version}: {summary}",
                        remediation=(
                            f"Upgrade {pkg.name} to {fixed} or later."
                            if fixed
                            else f"No fixed version of {pkg.name} is published; replace or remove it, "
                            "or request a time-limited exception."
                        ),
                        reference_url=f"https://osv.dev/vulnerability/{advisory}",
                        source_ids=sorted(set(group.ids) | set(group.aliases)),
                    )
                )
    return findings
