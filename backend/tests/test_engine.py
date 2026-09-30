"""Policy engine test matrix: precedence, exceptions, fail-closed/open, templates, determinism."""

import random
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from app import engine
from app.engine import EngineException, EngineFinding, EngineInput, ScannerStatus
from app.policy import PolicyDocument, parse_yaml, templates

NOW = datetime(2026, 9, 29, 12, 0, tzinfo=UTC)
TOOLS = ("gitleaks", "osv-scanner", "semgrep")


def policy(name: str = "strict", **changes) -> PolicyDocument:
    data = templates()[name].model_dump(mode="json")
    for key, value in changes.items():
        data[key] = data[key] | value if isinstance(value, dict) else value
    return PolicyDocument.model_validate(data)


def f(id: int, severity: str = "high", tool: str = "semgrep", fp: str | None = None) -> EngineFinding:
    return EngineFinding(id=id, fingerprint=fp or f"{id:064x}", source_tool=tool, rule_id=f"rule-{id}",
                         severity=severity, file_path="app.py", line_start=id)


def exc(fp_of: int, id: int = 1, status: str = "approved", expires_in: timedelta = timedelta(days=1),
        repository_id: int = 1) -> EngineException:
    return EngineException(id=id, fingerprint=f"{fp_of:064x}", repository_id=repository_id, status=status,
                           expires_at=NOW + expires_in)


def scanners(**overrides: str) -> list[ScannerStatus]:
    """All required scanners ok, except overrides (tool=status, or tool='absent' to omit)."""
    statuses = {t: overrides.get(t.replace("-", "_"), "ok") for t in TOOLS}
    return [ScannerStatus(tool=t, status=s) for t, s in statuses.items() if s != "absent"]


def run(pol: PolicyDocument | None = None, branch: str = "main", findings=(), statuses=None, exceptions=()):
    return engine.run(EngineInput(
        scan_id=1, repository_id=1, repository="acme/demo", commit_sha="a" * 40, target_branch=branch,
        findings=list(findings), scanner_statuses=scanners() if statuses is None else statuses,
        exceptions=list(exceptions), policy=pol or policy(), policy_version=3, evaluated_at=NOW,
    ))


# (case id, run kwargs, expected decision, expected decisive rule)
MATRIX = [
    # baseline
    ("clean-main-pass", {}, "PASS", None),
    ("low-and-info-only-pass", {"findings": [f(1, "low"), f(2, "info")]}, "PASS", None),
    # secrets and criticals: blocked everywhere by strict, and not waivable
    ("secret-unprotected-block", {"branch": "feature/x", "findings": [f(1, "low", "gitleaks")]}, "BLOCK", "secret"),
    ("secret-exception-not-waivable", {"findings": [f(1, "high", "gitleaks")], "exceptions": [exc(1)]},
     "BLOCK", "secret"),
    ("critical-unprotected-block", {"branch": "feature/x", "findings": [f(1, "critical")]},
     "BLOCK", "severity.critical"),
    ("critical-exception-not-waivable", {"findings": [f(1, "critical")], "exceptions": [exc(1)]},
     "BLOCK", "severity.critical"),
    # high: blocks protected branches unless an active, in-scope exception waives it
    ("high-protected-block", {"findings": [f(1)]}, "BLOCK", "severity.high"),
    ("high-protected-glob-block", {"branch": "release/2.0", "findings": [f(1)]}, "BLOCK", "severity.high"),
    ("high-unprotected-warn", {"branch": "feature/x", "findings": [f(1)]}, "WARN", "severity.high"),
    ("high-active-exception-pass", {"findings": [f(1)], "exceptions": [exc(1)]}, "PASS", None),
    ("high-expired-exception-block", {"findings": [f(1)], "exceptions": [exc(1, expires_in=-timedelta(seconds=1))]},
     "BLOCK", "severity.high"),
    ("high-exception-expiring-now-block", {"findings": [f(1)], "exceptions": [exc(1, expires_in=timedelta(0))]},
     "BLOCK", "severity.high"),
    ("high-pending-exception-block", {"findings": [f(1)], "exceptions": [exc(1, status="pending")]},
     "BLOCK", "severity.high"),
    ("high-rejected-exception-block", {"findings": [f(1)], "exceptions": [exc(1, status="rejected")]},
     "BLOCK", "severity.high"),
    ("high-revoked-exception-block", {"findings": [f(1)], "exceptions": [exc(1, status="revoked")]},
     "BLOCK", "severity.high"),
    ("high-exception-other-repo-block", {"findings": [f(1)], "exceptions": [exc(1, repository_id=2)]},
     "BLOCK", "severity.high"),
    ("high-exception-other-finding-block", {"findings": [f(1)], "exceptions": [exc(2)]}, "BLOCK", "severity.high"),
    # medium / low / unknown
    ("medium-warn", {"findings": [f(1, "medium")]}, "WARN", "severity.medium"),
    ("low-configured-to-warn", {"pol": policy(actions={"low": {"protected": "WARN", "other": "WARN"}}),
                                "findings": [f(1, "low")]}, "WARN", "severity.low"),
    ("unknown-judged-as-high-block", {"findings": [f(1, "unknown")]}, "BLOCK", "severity.high"),
    ("unknown-as-medium-warn", {"pol": policy(unknown_severity_as="medium"), "findings": [f(1, "unknown")]},
     "WARN", "severity.medium"),
    # completeness: fail closed on protected branches, configurable fail_open
    ("missing-scanner-protected-block", {"statuses": scanners(osv_scanner="absent")}, "BLOCK", "scanner.completeness"),
    ("failed-scanner-protected-block", {"statuses": scanners(semgrep="failed")}, "BLOCK", "scanner.completeness"),
    ("invalid-scanner-protected-block", {"statuses": scanners(gitleaks="invalid")}, "BLOCK", "scanner.completeness"),
    ("failed-scanner-unprotected-warn", {"branch": "feature/x", "statuses": scanners(semgrep="failed")},
     "WARN", "scanner.completeness"),
    ("fail-open-protected-warn", {"pol": policy(fail_open=True), "statuses": scanners(semgrep="missing")},
     "WARN", "scanner.completeness"),
    ("no-scanners-at-all-block", {"statuses": []}, "BLOCK", "scanner.completeness"),
    # precedence
    ("completeness-precedes-findings", {"statuses": scanners(semgrep="failed"), "findings": [f(1, "critical")]},
     "BLOCK", "scanner.completeness"),
    ("secret-precedes-critical", {"findings": [f(1, "critical", "gitleaks"), f(2, "critical")]}, "BLOCK", "secret"),
    ("block-beats-earlier-warn", {"branch": "feature/x", "findings": [f(1), f(2, "critical")]},
     "BLOCK", "severity.critical"),
    ("block-beats-later-warn", {"findings": [f(1), f(2, "medium")]}, "BLOCK", "severity.high"),
    # permissive template, for comparison
    ("permissive-critical-protected-warn", {"pol": policy("permissive"), "findings": [f(1, "critical")]},
     "WARN", "severity.critical"),
    ("permissive-secret-protected-block", {"pol": policy("permissive"), "findings": [f(1, "high", "gitleaks")]},
     "BLOCK", "secret"),
    ("permissive-secret-unprotected-warn", {"pol": policy("permissive"), "branch": "feature/x",
                                            "findings": [f(1, "high", "gitleaks")]}, "WARN", "secret"),
    ("permissive-secret-exception-waived", {"pol": policy("permissive"), "findings": [f(1, "high", "gitleaks")],
                                            "exceptions": [exc(1)]}, "PASS", None),
    ("permissive-missing-scanner-fails-open", {"pol": policy("permissive"), "statuses": scanners(semgrep="absent")},
     "WARN", "scanner.completeness"),
    ("permissive-high-unprotected-pass", {"pol": policy("permissive"), "branch": "feature/x", "findings": [f(1)]},
     "PASS", None),
]


@pytest.mark.parametrize("kwargs, expected, decisive", [pytest.param(*c[1:], id=c[0]) for c in MATRIX])
def test_policy_matrix(kwargs, expected, decisive):
    result = run(**kwargs)
    assert (result.decision, result.decisive_rule) == (expected, decisive)
    # Invariant: every finding ID appears in exactly one reason.
    cited = sorted(i for r in result.decision_reasons for i in r.finding_ids)
    assert cited == sorted(x.id for x in kwargs.get("findings", []))


def test_matrix_has_at_least_20_cases():
    assert len(MATRIX) >= 20


# --- determinism ----------------------------------------------------------------

BUSY = dict(
    branch="main",
    findings=[f(i, sev, tool) for i, (sev, tool) in enumerate(
        [("critical", "osv-scanner"), ("high", "semgrep"), ("high", "gitleaks"), ("medium", "semgrep"),
         ("low", "osv-scanner"), ("unknown", "semgrep"), ("info", "semgrep"), ("high", "semgrep")], start=1)],
    exceptions=[exc(8, id=5), exc(2, id=6, status="pending"), exc(4, id=7, expires_in=-timedelta(days=1))],
    statuses=scanners(osv_scanner="failed"),
)


def test_identical_input_gives_identical_output():
    assert run(**BUSY).model_dump_json() == run(**BUSY).model_dump_json()


def test_input_order_does_not_change_output():
    rng = random.Random(7)
    shuffled = {k: rng.sample(v, len(v)) if isinstance(v, list) else v for k, v in BUSY.items()}
    assert run(**shuffled).model_dump_json() == run(**BUSY).model_dump_json()


# --- decision contents ----------------------------------------------------------


def test_decision_object_fields_and_reason_details():
    d = run(**BUSY)
    assert (d.scan_id, d.repository, d.commit_sha, d.policy_name, d.policy_version) == (1, "acme/demo", "a" * 40,
                                                                                       "strict", 3)
    assert d.policy_hash == templates()["strict"].sha256()
    assert d.evaluated_at == NOW
    assert [s.tool for s in d.scanner_statuses] == list(TOOLS)
    by_rule = {r.rule: r for r in d.decision_reasons}
    assert [r.rule for r in d.decision_reasons] == [
        "scanner.completeness", "secret", "severity.critical", "severity.high", "severity.medium",
        "severity.low", "severity.info", "exceptions", "risk_score"]
    assert by_rule["exceptions"].finding_ids == [8]
    assert by_rule["severity.high"].finding_ids == [2, 6]  # 6 is unknown, judged as high
    assert "osv-scanner is failed" in by_rule["scanner.completeness"].explanation
    assert "protected branch 'main'" in by_rule["severity.high"].explanation
    assert "rule-2 at app.py:2" in by_rule["severity.high"].explanation


def test_dedup_judges_a_fingerprint_once_and_keeps_all_ids():
    same = "f" * 64
    d = run(findings=[f(1, "medium", fp=same), f(2, "high", fp=same)])
    [high] = [r for r in d.decision_reasons if r.rule == "severity.high"]
    assert high.finding_ids == [1, 2]
    assert "severity.medium" not in {r.rule for r in d.decision_reasons}
    assert d.counts_by_severity["medium"] == 1  # counted once, by its first finding


def test_risk_score_is_weighted_sum_of_judged_findings():
    d = run(findings=[f(1, "critical"), f(2), f(3), f(4, "low"), f(5, "medium")], exceptions=[exc(5)])
    assert d.risk_score == 10 + 5 + 5 + 1  # medium #5 is waived
    [risk] = [r for r in d.decision_reasons if r.rule == "risk_score"]
    assert risk.explanation == "Risk score 21 = 1xcritical(10) + 2xhigh(5) + 1xlow(1)."


# --- templates ------------------------------------------------------------------


def test_yaml_aliases_rejected():
    with pytest.raises(yaml.YAMLError, match="aliases"):
        parse_yaml("a: &x [1]\nb: *x\n")
    assert parse_yaml("branches: ['release/*']") == {"branches": ["release/*"]}


def test_templates_load_and_hash_by_meaning_not_text():
    assert set(templates()) == {"strict", "permissive"}
    for doc in templates().values():
        assert PolicyDocument.model_validate(parse_yaml(doc.to_yaml())).sha256() == doc.sha256()
    assert templates()["strict"].sha256() != templates()["permissive"].sha256()


def test_reasons_follow_the_documented_precedence():
    """Every finding rule fires here, so the reasons list shows the order evaluate_rules() really uses."""
    from app import engine

    severities = ["info", "low", "medium", "high", "critical"]
    findings = [{"id": i, "fingerprint": f"{i:064x}", "source_tool": "semgrep", "rule_id": "r", "severity": sev}
                for i, sev in enumerate(severities, start=1)]
    findings.append({"id": 9, "fingerprint": f"{9:064x}", "source_tool": "gitleaks", "rule_id": "k", "severity": "critical"})
    doc = engine.run(engine.EngineInput(
        scan_id=1, repository_id=1, repository="acme/demo", commit_sha="a" * 40, target_branch="main",
        findings=findings, scanner_statuses=[engine.ScannerStatus(tool="semgrep", status="failed")],
        policy=templates()["strict"], policy_version=0, evaluated_at=datetime(2026, 1, 1, tzinfo=UTC)))
    judged = [r.rule for r in doc.decision_reasons if r.rule in engine.PRECEDENCE]
    assert judged == list(engine.PRECEDENCE)
    assert doc.decisive_rule == "scanner.completeness"  # first reason with the winning effect (BLOCK)
