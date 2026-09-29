import json
from pathlib import Path

import pytest

from app.normalize import dedupe, normalize
from app.normalize.osv import _cvss_band, _lowest_fix_above
from app.normalize.schema import NormalizedFinding, ScannerOutputError, Severity, fingerprint

# Real scanner output from scanners/run_scanners.py (mounted at /scanners/samples in Docker).
SAMPLES = Path(__file__).resolve().parents[2] / "scanners" / "samples"
REPO = "commitshield-demo/demo-repo"
TOOLS = ("semgrep", "gitleaks", "osv-scanner")


def sample(variant: str, tool: str) -> list[NormalizedFinding]:
    return normalize(tool, (SAMPLES / variant / f"{tool}.json").read_bytes(), REPO)


def by_rule(findings):
    return {f.rule_id.split(".")[-1]: f for f in findings}


# --- adapters on real samples -------------------------------------------------


@pytest.mark.parametrize("tool", TOOLS)
def test_clean_baseline_has_no_findings(tool):
    assert sample("baseline", tool) == []


def test_semgrep_sample():
    found = by_rule(sample("vulnerable-demo", "semgrep"))
    assert set(found) == {"sql-string-building", "subprocess-shell-true", "eval-non-literal"}
    sql = found["sql-string-building"]
    assert (sql.file_path, sql.line_start, sql.severity, sql.original_severity) == ("app.py", 20, "high", "ERROR")
    assert sql.confidence == "high"
    assert found["eval-non-literal"].file_path == "server.js"
    assert "Autofix" in found["subprocess-shell-true"].remediation


def test_gitleaks_sample_masks_secret():
    raw = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())
    [leak] = sample("vulnerable-demo", "gitleaks")
    assert (leak.rule_id, leak.file_path, leak.line_start, leak.severity) == ("github-pat", "config.py", 2, "critical")
    assert leak.message_redacted.endswith("Secret: ghp_****")
    assert leak.source_ids == [raw[0]["Fingerprint"]]
    assert raw[0]["Secret"] not in leak.model_dump_json()


def test_osv_sample():
    findings = sample("vulnerable-demo", "osv-scanner")
    by_adv = {f.advisory_id: f for f in findings}
    pyyaml = by_adv["GHSA-8q59-q68h-6hv4"]
    assert (pyyaml.ecosystem, pyyaml.package, pyyaml.package_version) == ("PyPI", "pyyaml", "5.3.1")
    assert (pyyaml.severity, pyyaml.original_severity, pyyaml.fixed_version) == ("critical", "9.8", "5.4")
    assert pyyaml.file_path == "requirements.txt"
    assert "CVE-2020-14343" in pyyaml.source_ids and "PYSEC-2021-142" in pyyaml.source_ids
    lodash = [f for f in findings if f.package == "lodash"]
    assert len(lodash) == 4
    assert by_adv["GHSA-p6mc-m468-83gw"].fixed_version == "4.17.19"
    assert by_adv["GHSA-29mw-wpgm-hmr9"].severity == "medium"  # CVSS 5.3


def test_osv_sample_duplicate_package_entries_are_merged():
    raw = json.loads((SAMPLES / "vulnerable-demo" / "osv-scanner.json").read_text())
    raw_pyyaml = [p for r in raw["results"] for p in r["packages"] if p["package"]["name"] == "pyyaml"]
    assert len(raw_pyyaml) == 2  # OSV reports it twice...
    assert len([f for f in sample("vulnerable-demo", "osv-scanner") if f.package == "pyyaml"]) == 1  # ...we keep one


def test_no_raw_secret_in_any_normalized_output():
    secret = json.loads((SAMPLES / "vulnerable-demo" / "gitleaks.json").read_text())[0]["Secret"]
    dumped = json.dumps([f.model_dump(mode="json") for t in TOOLS for f in sample("vulnerable-demo", t)])
    assert secret not in dumped


@pytest.mark.parametrize("raw", [
    "commitshield.python.sql-string-building",
    "rules.commitshield.python.sql-string-building",  # Docker: rules mounted at /rules
    "home.runner.work.demo.demo..commitshield.semgrep.commitshield.python.sql-string-building",  # CI, native
])
def test_local_semgrep_rule_ids_are_stable_wherever_the_scanner_ran(raw):
    [f] = normalize("semgrep", semgrep_json(semgrep_result(check_id=raw)), REPO)
    assert f.rule_id == "commitshield.python.sql-string-building"


def test_registry_rule_ids_are_untouched():
    rid = "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
    [f] = normalize("semgrep", semgrep_json(semgrep_result(check_id=rid)), REPO)
    assert f.rule_id == rid


# --- severity mapping ---------------------------------------------------------


def semgrep_result(severity="ERROR", message="msg", check_id="r1", line=1, path="a.py", metadata=None):
    return {"check_id": check_id, "path": path, "start": {"line": line, "col": 1},
            "extra": {"message": message, "severity": severity, "metadata": metadata or {}}}


def semgrep_json(*results) -> bytes:
    return json.dumps({"results": list(results)}).encode()


@pytest.mark.parametrize("raw, expected", [
    ("CRITICAL", "critical"), ("ERROR", "high"), ("HIGH", "high"), ("WARNING", "medium"),
    ("MEDIUM", "medium"), ("LOW", "low"), ("INFO", "info"), ("warning", "medium"), ("EXPERIMENTAL", "unknown"),
])
def test_semgrep_severity_mapping_keeps_original(raw, expected):
    [f] = normalize("semgrep", semgrep_json(semgrep_result(severity=raw)), REPO)
    assert (f.severity, f.original_severity) == (expected, raw)


@pytest.mark.parametrize("score, expected", [
    ("10.0", "critical"), ("9.0", "critical"), ("8.9", "high"), ("7.0", "high"), ("6.9", "medium"),
    ("4.0", "medium"), ("3.9", "low"), ("0.1", "low"), ("0.0", "info"), ("", None), ("n/a", None),
])
def test_cvss_bands(score, expected):
    assert _cvss_band(score) == expected


def osv_json(max_severity="", db_severity=None, fixed=("2.0.0",), version="1.0.0") -> bytes:
    vuln = {"id": "GHSA-aaaa", "summary": "bad", "aliases": ["CVE-1"],
            "affected": [{"package": {"name": "pkg"}, "ranges": [{"events": [{"introduced": "0"}] +
                                                                  [{"fixed": v} for v in fixed]}]}],
            "database_specific": {"severity": db_severity} if db_severity else {}}
    return json.dumps({"results": [{"source": {"path": "/src/requirements.txt"}, "packages": [{
        "package": {"name": "pkg", "version": version, "ecosystem": "PyPI"},
        "vulnerabilities": [vuln],
        "groups": [{"ids": ["GHSA-aaaa"], "aliases": ["CVE-1", "GHSA-aaaa"], "max_severity": max_severity}],
    }]}]}).encode()


def test_osv_falls_back_to_ghsa_label_then_unknown():
    [f] = normalize("osv-scanner", osv_json(db_severity="MODERATE"), REPO)
    assert (f.severity, f.original_severity) == ("medium", "MODERATE")
    [f] = normalize("osv-scanner", osv_json(), REPO)
    assert (f.severity, f.original_severity) == ("unknown", None)


def test_gitleaks_generic_rule_is_high_not_critical():
    leak = {"RuleID": "generic-api-key", "File": "a.py", "StartLine": 3, "Secret": "abcdefgh12345678",
            "Fingerprint": "a.py:generic-api-key:3"}
    [f] = normalize("gitleaks", json.dumps([leak]).encode(), REPO)
    assert (f.severity, f.confidence) == ("high", "medium")


def test_fixed_version_is_lowest_fix_above_current():
    assert _lowest_fix_above("5.3.1", ["4.2b1", "5.4", "6.0.1"]) == "5.4"
    assert _lowest_fix_above("4.17.15", ["4.17.21", "4.17.19"]) == "4.17.19"
    assert _lowest_fix_above("9.0", ["5.4"]) is None


# --- fingerprinting -----------------------------------------------------------


def test_code_fingerprint_is_tool_rule_repo_file_line():
    [a] = normalize("semgrep", semgrep_json(semgrep_result(line=5, message="one")), REPO)
    [b] = normalize("semgrep", semgrep_json(semgrep_result(line=5, message="different text")), REPO)
    [c] = normalize("semgrep", semgrep_json(semgrep_result(line=6)), REPO)
    [d] = normalize("semgrep", semgrep_json(semgrep_result(line=5)), "other/repo")
    assert a.fingerprint == b.fingerprint == fingerprint("semgrep", "r1", REPO, "a.py", 5)
    assert len({a.fingerprint, c.fingerprint, d.fingerprint}) == 3


def test_dependency_fingerprint_ignores_version_and_file():
    [a] = normalize("osv-scanner", osv_json(version="1.0.0"), REPO)
    [b] = normalize("osv-scanner", osv_json(version="1.2.0"), "other/repo")
    assert a.fingerprint == b.fingerprint == fingerprint("osv-scanner", "PyPI", "pkg", "GHSA-aaaa")


def test_fingerprint_parts_cannot_collide_by_concatenation():
    assert fingerprint("a|b", "c") != fingerprint("a", "b|c")
    assert fingerprint("semgrep", "r", REPO, "a.py", 1) != fingerprint("gitleaks", "r", REPO, "a.py", 1)


# --- dedup --------------------------------------------------------------------


def finding(fp="a" * 64, severity="low", source_ids=("s1",), message="m"):
    return NormalizedFinding(fingerprint=fp, tool="semgrep", rule_id="r", severity=severity,
                             message_redacted=message, source_ids=list(source_ids))


def test_dedup_merges_same_fingerprint_keeping_all_source_ids_and_max_severity():
    [merged] = dedupe([finding(source_ids=["s1"]), finding(severity="high", source_ids=["s2", "s1"])])
    assert merged.source_ids == ["s1", "s2"]
    assert merged.severity == Severity.HIGH


def test_dedup_never_merges_by_similar_text():
    assert len(dedupe([finding(fp="a" * 64, message="same"), finding(fp="b" * 64, message="same")])) == 2


def test_dedup_does_not_mutate_input():
    first = finding(source_ids=["s1"])
    dedupe([first, finding(source_ids=["s2"])])
    assert first.source_ids == ["s1"]


# --- validation ---------------------------------------------------------------


@pytest.mark.parametrize("tool, payload", [
    ("semgrep", b"not json"),
    ("semgrep", b"{}"),  # no results key
    ("semgrep", semgrep_json(semgrep_result(line=0))),
    ("gitleaks", b'{"RuleID": "x"}'),  # object, not a list
    ("gitleaks", b'[{"RuleID": "x"}]'),  # missing fields
    ("osv-scanner", b'{"results": [{"packages": []}]}'),  # no source
    ("semgrep", semgrep_json(semgrep_result(check_id="x" * 256))),  # longer than DB column
])
def test_malformed_input_rejected(tool, payload):
    with pytest.raises(ScannerOutputError):
        normalize(tool, payload, REPO)


def test_payload_size_limit():
    with pytest.raises(ScannerOutputError, match="limit"):
        normalize("semgrep", semgrep_json(semgrep_result()), REPO, max_bytes=10)


def test_unknown_tool_rejected():
    with pytest.raises(ScannerOutputError, match="unknown scanner"):
        normalize("trivy", b"{}", REPO)


def test_rejection_message_never_echoes_input():
    token = "ghp_" + "Z9y8X7w6" * 5  # fake
    leak = {"RuleID": "github-pat", "File": "a.py", "StartLine": "not-a-line", "Secret": token, "Fingerprint": "x"}
    with pytest.raises(ScannerOutputError) as exc:
        normalize("gitleaks", json.dumps([leak]).encode(), REPO)
    assert token not in str(exc.value)
    assert exc.value.__cause__ is None and exc.value.__suppress_context__


# --- redaction at parse time --------------------------------------------------


def test_free_text_from_any_scanner_is_redacted():
    token = "ghp_" + "Z9y8X7w6" * 5  # fake
    [f] = normalize("semgrep", semgrep_json(semgrep_result(message=f"hardcoded {token} found")), REPO)
    assert f.message_redacted == "hardcoded ghp_**** found"
    [f] = normalize("osv-scanner", osv_json().replace(b'"bad"', f'"leaks password={token}"'.encode()), REPO)
    assert token not in f.message_redacted
