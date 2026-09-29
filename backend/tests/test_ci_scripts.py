"""Contract tests: the CI scripts in scanners/ produce uploads the API accepts."""

import importlib.util
import json
from pathlib import Path

from conftest import REPO, SAMPLES, TOOLS

SCANNERS_DIR = SAMPLES.parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCANNERS_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


upload = load("upload")
run_scanners = load("run_scanners")


def artifacts(tmp_path: Path, tools=TOOLS) -> Path:
    """Lay out samples the way actions/download-artifact does: one directory per scanner job."""
    manifest = json.loads((SAMPLES / "vulnerable-demo" / "manifest.json").read_text())
    for tool in tools:
        job = tmp_path / "artifacts" / f"commitshield-{tool}"
        job.mkdir(parents=True)
        (job / f"{tool}.json").write_text((SAMPLES / "vulnerable-demo" / f"{tool}.json").read_text())
        (job / "manifest.json").write_text(json.dumps({"scanners": {tool: manifest["scanners"][tool]}}))
    return tmp_path / "artifacts"


def actions_env(tmp_path: Path) -> dict:
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7, "head": {"sha": "d" * 40, "ref": "vulnerable-demo"},
                                                  "base": {"ref": "main"}}}))
    return {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": REPO,
            "GITHUB_SHA": "e" * 40, "GITHUB_REF_NAME": "7/merge"}


def test_upload_script_payload_is_accepted_by_the_api(client, ci, tmp_path):
    payload = upload.build_payload(artifacts(tmp_path), actions_env(tmp_path))
    assert (payload["commit_sha"], payload["pr_number"], payload["base_branch"]) == ("d" * 40, 7, "main")
    r = client.post("/api/scans/results", json=payload, headers=ci.headers)
    assert r.status_code == 201, r.text
    assert r.json()["decision"]["decision"] == "BLOCK"
    report = upload.report(r.json())
    assert report.startswith("## CommitShield: BLOCK") and "`secret`" in report


def test_missing_scanner_artifact_fails_closed(client, ci, tmp_path):
    payload = upload.build_payload(artifacts(tmp_path, tools=("semgrep", "gitleaks")), actions_env(tmp_path))
    d = client.post("/api/scans/results", json=payload, headers=ci.headers).json()["decision"]
    assert (d["decision"], d["decisive_rule"]) == ("BLOCK", "scanner.completeness")


def test_runner_masks_gitleaks_secrets_before_writing():
    secret = "ghp_" + "Z9y8X7w6" * 5  # fake
    [leak] = run_scanners.mask_gitleaks([{"Secret": secret, "Match": f"TOKEN = '{secret}'", "Line": f"x={secret}"}])
    assert leak == {"Secret": "ghp_****", "Match": "TOKEN = 'ghp_****'", "Line": "x=ghp_****"}


def test_runner_makes_osv_paths_repo_relative():
    report = {"results": [{"source": {"path": "/home/runner/work/demo/demo/app/requirements.txt"}}]}
    run_scanners.relativize_osv(report, "/home/runner/work/demo/demo")
    assert report["results"][0]["source"]["path"] == "app/requirements.txt"


def test_runner_captures_masked_context_around_findings(tmp_path):
    secret = "ghp_" + "Z9y8X7w6" * 5  # fake
    (tmp_path / "config.py").write_text(f"import os\n# token\nTOKEN = '{secret}'\nDEBUG = False\nx = 1\ny = 2\n")
    [leak] = run_scanners.add_context("gitleaks", [{"File": "config.py", "StartLine": 3, "Secret": secret}], tmp_path)
    assert leak["CommitShieldContext"] == {"start": 1, "lines": ["import os", "# token", "TOKEN = 'ghp_****'",
                                                                  "DEBUG = False", "x = 1"]}
    semgrep = {"results": [{"path": "missing.py", "start": {"line": 1}, "end": {"line": 1}, "extra": {}}]}
    assert run_scanners.add_context("semgrep", semgrep, tmp_path)["results"][0]["extra"]["commitshield_context"] is None


def test_gitleaks_scans_the_pr_commit_range_when_given():
    spec = run_scanners.SCANNERS["gitleaks"]
    cmd, _ = run_scanners._command("gitleaks", spec, Path("/repo"), native=True, git_range="abc..def")
    assert cmd[1:5] == ["git", str(Path("/repo")), "--log-opts", "abc..def"] and "--report-path" in cmd
    cmd, _ = run_scanners._command("gitleaks", spec, Path("/repo"), native=True)
    assert cmd[1:3] == ["dir", str(Path("/repo"))]
