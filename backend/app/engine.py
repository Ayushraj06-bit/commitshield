"""Deterministic decision engine. Pure function: the decision depends only on EngineInput
(evaluated_at included), so identical input always gives an identical decision.

Pipeline, in order (user-facing description: policies/README.md):
  1. validate completeness  every required scanner must report "ok"
  2. normalize severity     "unknown" becomes policy.unknown_severity_as
  3. dedup                  one judgement per fingerprint; every finding ID is kept
  4. attach context         is the target branch protected?
  5. apply exceptions       approved + unexpired + same repository + same fingerprint, and the
                            finding's rule is listed in policy.exceptions_can_waive
  6. evaluate rules         each finding is judged by the FIRST matching rule in PRECEDENCE
  7. build decision         worst effect wins: BLOCK > WARN > PASS
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict

from app.normalize.schema import SEVERITY_RANK, Severity
from app.policy import Effect, PolicyDocument, RuleName

FINDING_RULES: tuple[RuleName, ...] = ("secret", "critical", "high", "medium", "low", "info")
# Rule precedence, derived from the order evaluate_rules() walks: "scanner.completeness" is judged first, then each
# finding goes to the first rule it matches. The decisive rule is the first reason with the winning effect.
PRECEDENCE = ("scanner.completeness", *(r if r == "secret" else f"severity.{r}" for r in FINDING_RULES))
EFFECT_RANK = {"PASS": 0, "WARN": 1, "BLOCK": 2}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)


class EngineFinding(_Frozen):
    id: int
    fingerprint: str
    track_key: str | None = None  # content-based; exceptions match on it so they survive code moving
    source_tool: str
    rule_id: str
    severity: Severity
    file_path: str | None = None
    line_start: int | None = None
    package: str | None = None
    advisory_id: str | None = None


class EngineException(_Frozen):
    id: int
    fingerprint: str
    track_key: str | None = None
    repository_id: int
    status: str
    expires_at: AwareDatetime


class ScannerStatus(_Frozen):
    tool: str
    status: Literal["ok", "failed", "missing", "invalid"]
    version: str | None = None
    exit_code: int | None = None
    detail: str | None = None


class EngineInput(_Frozen):
    scan_id: int
    repository_id: int
    repository: str
    commit_sha: str
    target_branch: str
    findings: list[EngineFinding]
    scanner_statuses: list[ScannerStatus]
    exceptions: list[EngineException] = []
    policy: PolicyDocument
    policy_version: int
    evaluated_at: AwareDatetime


class Reason(_Frozen):
    rule: str
    effect: Literal["BLOCK", "WARN", "PASS", "INFO"]
    finding_ids: list[int]
    explanation: str


class DecisionDoc(_Frozen):
    scan_id: int
    repository: str
    commit_sha: str
    policy_name: str
    policy_version: int
    policy_hash: str
    decision: Effect
    decisive_rule: str | None
    decision_reasons: list[Reason]
    counts_by_severity: dict[str, int]
    risk_score: int
    scanner_statuses: list[ScannerStatus]
    evaluated_at: datetime

    @property
    def excepted_finding_ids(self) -> list[int]:
        return [i for r in self.decision_reasons if r.rule == "exceptions" for i in r.finding_ids]


@dataclass(frozen=True)
class _Judged:
    ids: tuple[int, ...]
    finding: EngineFinding  # lowest-ID representative
    severity: Severity  # effective severity after step 2

    @property
    def rule(self) -> RuleName:
        return "secret" if self.finding.source_tool == "gitleaks" else self.severity.value

    def describe(self) -> str:
        f = self.finding
        if f.package:
            return f"{f.package} {f.advisory_id}"
        return f"{f.rule_id} at {f.file_path}:{f.line_start}"


# --- steps ---------------------------------------------------------------------


def validate_completeness(inp: EngineInput) -> list[ScannerStatus]:
    by_tool = {s.tool: s for s in inp.scanner_statuses}
    for tool in inp.policy.required_scanners:
        by_tool.setdefault(tool, ScannerStatus(tool=tool, status="missing"))
    return sorted(by_tool.values(), key=lambda s: s.tool)


def normalize_severity(inp: EngineInput) -> list[tuple[EngineFinding, Severity]]:
    unknown_as = inp.policy.unknown_severity_as
    return [(f, unknown_as if f.severity == Severity.UNKNOWN else f.severity)
            for f in sorted(inp.findings, key=lambda f: f.id)]


def dedup(findings: list[tuple[EngineFinding, Severity]]) -> list[_Judged]:
    groups: dict[str, list[tuple[EngineFinding, Severity]]] = {}
    for f, sev in findings:
        groups.setdefault(f.fingerprint, []).append((f, sev))
    return [_Judged(ids=tuple(f.id for f, _ in group), finding=group[0][0],
                    severity=max((sev for _, sev in group), key=SEVERITY_RANK.__getitem__))
            for group in groups.values()]


def is_protected(inp: EngineInput) -> bool:
    return any(fnmatchcase(inp.target_branch, pattern) for pattern in inp.policy.protected_branches)


def apply_exceptions(inp: EngineInput, judged: list[_Judged]):
    """Returns (still judged, waived [(finding, exception)], ignored [(finding, exception)])."""
    active: dict[str, EngineException] = {}
    for e in sorted(inp.exceptions, key=lambda e: e.id):
        if e.status == "approved" and e.expires_at > inp.evaluated_at and e.repository_id == inp.repository_id:
            active.setdefault(e.fingerprint, e)
            if e.track_key:
                active.setdefault(f"track:{e.track_key}", e)
    keep, waived, ignored = [], [], []
    for j in judged:
        exc = active.get(j.finding.fingerprint) or (
            active.get(f"track:{j.finding.track_key}") if j.finding.track_key else None)
        if exc and j.rule in inp.policy.exceptions_can_waive:
            waived.append((j, exc))
        else:
            keep.append(j)
            if exc:
                ignored.append((j, exc))
    return keep, waived, ignored


def evaluate_rules(inp: EngineInput, statuses, judged, waived, ignored, protected: bool) -> list[Reason]:
    policy, branch = inp.policy, inp.target_branch
    kind = "protected" if protected else "unprotected"
    reasons = []

    incomplete = [s for s in statuses if s.tool in policy.required_scanners and s.status != "ok"]
    if incomplete:
        effect = "BLOCK" if protected and not policy.fail_open else "WARN"
        why = ("the policy fails open" if policy.fail_open else
               f"'{branch}' is protected and the policy fails closed" if protected else
               f"'{branch}' is not a protected branch")
        listed = ", ".join(f"{s.tool} is {s.status}" for s in incomplete)
        reasons.append(Reason(rule="scanner.completeness", effect=effect, finding_ids=[], explanation=(
            f"Required scanner results are incomplete ({listed}), so their findings are unknown. "
            f"{effect} because {why}.")))

    for rule in FINDING_RULES:
        group = [j for j in judged if j.rule == rule]
        if not group:
            continue
        action = getattr(policy.actions, rule)
        effect = action.protected if protected else action.other
        noun = "secret" if rule == "secret" else f"{rule}-severity finding"
        examples = "; ".join(j.describe() for j in group[:3]) + ("; ..." if len(group) > 3 else "")
        text = (f"{len(group)} {noun}{'' if len(group) == 1 else 's'} ({examples}). Policy '{policy.name}' "
                f"sets {effect} for {rule} findings on {kind} branch '{branch}'.")
        skipped = [e for j, e in ignored if j.rule == rule]
        if skipped:
            text += (f" {len(skipped)} approved exception(s) not applied: policy '{policy.name}' "
                     f"does not allow waiving {rule} findings.")
        reasons.append(Reason(rule="secret" if rule == "secret" else f"severity.{rule}", effect=effect,
                              finding_ids=sorted(i for j in group for i in j.ids), explanation=text))

    if waived:
        refs = ", ".join(f"#{e.id} until {e.expires_at:%Y-%m-%d}" for _, e in waived)
        reasons.append(Reason(rule="exceptions", effect="INFO",
                              finding_ids=sorted(i for j, _ in waived for i in j.ids),
                              explanation=f"{len(waived)} finding(s) waived by approved, unexpired exceptions ({refs})."))
    return reasons


def build_decision(inp: EngineInput, statuses, judged, all_judged, reasons: list[Reason]) -> DecisionDoc:
    weights = inp.policy.risk_weights
    per_severity = Counter(j.severity for j in judged)
    risk = sum(weights.get(sev, 0) * n for sev, n in per_severity.items())
    terms = " + ".join(f"{per_severity[s]}x{s.value}({weights.get(s, 0)})"
                       for s in Severity if per_severity[s])
    reasons = [*reasons, Reason(rule="risk_score", effect="INFO", finding_ids=[],
                                explanation=f"Risk score {risk} = {terms or 'no judged findings'}.")]

    decision = max((r.effect for r in reasons if r.effect in EFFECT_RANK), key=EFFECT_RANK.__getitem__,
                   default="PASS")
    decisive = next((r.rule for r in reasons if r.effect == decision and decision != "PASS"), None)
    if decision == "PASS":
        reasons.append(Reason(rule="pass", effect="PASS", finding_ids=[], explanation=(
            "All required scanners succeeded and no finding matched a WARN or BLOCK rule.")))

    counts = {s.value: 0 for s in Severity} | Counter(j.finding.severity.value for j in all_judged)
    return DecisionDoc(
        scan_id=inp.scan_id, repository=inp.repository, commit_sha=inp.commit_sha,
        policy_name=inp.policy.name, policy_version=inp.policy_version, policy_hash=inp.policy.sha256(),
        decision=decision, decisive_rule=decisive, decision_reasons=reasons, counts_by_severity=counts,
        risk_score=risk, scanner_statuses=statuses, evaluated_at=inp.evaluated_at,
    )


def run(inp: EngineInput) -> DecisionDoc:
    statuses = validate_completeness(inp)
    normalized = normalize_severity(inp)
    all_judged = dedup(normalized)
    protected = is_protected(inp)
    judged, waived, ignored = apply_exceptions(inp, all_judged)
    reasons = evaluate_rules(inp, statuses, judged, waived, ignored, protected)
    return build_decision(inp, statuses, judged, all_judged, reasons)
