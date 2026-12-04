"""Contract tests: the CI scripts in scanners/ produce uploads the API accepts."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import REPO, SAMPLES, TOOLS, auth_headers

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


def test_scanner_stderr_reaches_the_raw_output_view(client, ci, tmp_path, make_user):
    root = artifacts(tmp_path)
    manifest_path = root / "commitshield-osv-scanner" / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["scanners"]["osv-scanner"]["stderr"] = "Scanned package-lock.json file and found 3 packages\n"
    manifest_path.write_text(json.dumps(manifest))
    scan_id = client.post("/api/scans/results", json=upload.build_payload(root, actions_env(tmp_path)),
                          headers=ci.headers).json()["scan_id"]
    raw = client.get(f"/api/scans/{scan_id}/raw-output", headers=auth_headers(make_user())).json()
    osv = next(o for o in raw if o["tool"] == "osv-scanner")
    assert osv["stderr"] == "Scanned package-lock.json file and found 3 packages\n"
    assert json.loads(osv["stdout"]) == json.loads((SAMPLES / "vulnerable-demo" / "osv-scanner.json").read_text())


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


def test_gitleaks_scans_the_pr_commit_range_when_given(tmp_path):
    spec = run_scanners.SCANNERS["gitleaks"]
    (tmp_path / ".git").mkdir()
    cmd, _ = run_scanners._command("gitleaks", spec, tmp_path, native=True, git_range="abc..def")
    # The .git dir, not the checkout: git mode would load a .gitleaksignore the PR adds to the checkout.
    assert cmd[1:5] == ["git", f"{tmp_path}/.git", "--log-opts", "abc..def"] and "--report-path" in cmd
    cmd, _ = run_scanners._command("gitleaks", spec, tmp_path, native=True)
    assert cmd[1:3] == ["dir", str(tmp_path)]


WORKFLOW = SCANNERS_DIR.parent / "demo-repo" / "app" / ".github" / "workflows" / "commitshield.yml"


@pytest.mark.skipif(not WORKFLOW.exists(), reason="demo-repo is not mounted (it is in CI)")
def test_gitleaks_job_checks_out_full_pr_history():
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["scan"]["steps"]
    depth = next(s for s in steps if s.get("with", {}).get("path") == "pr")["with"]["fetch-depth"]
    # In GitHub expressions a bare 0 is falsy: `cond && 0 || 1` is always 1, a shallow clone Gitleaks can't range over.
    assert depth == "${{ matrix.scanner == 'gitleaks' && '0' || '1' }}"


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_demo_repo_build_commits_every_overlay_file(tmp_path):
    """Overlay files the same size as the file they replace (PyYAML==6.0.3 -> 5.3.1) used to be skipped by git."""
    build = SCANNERS_DIR.parent / "demo-repo" / "build_demo_repo.py"
    repo = tmp_path / "demo"
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run([sys.executable, str(build), str(repo)], check=True, env=env)
    overlay = build.parent / "vulnerable-demo"
    for f in overlay.rglob("*"):
        if f.is_file():
            path = f.relative_to(overlay).as_posix()
            committed = subprocess.run(["git", "-C", str(repo), "show", f"vulnerable-demo:{path}"], check=True,
                                       capture_output=True).stdout
            assert committed.replace(b"\r\n", b"\n") == f.read_bytes().replace(b"\r\n", b"\n"), path


def test_gitleaks_git_range_needs_a_real_git_dir(tmp_path):
    with pytest.raises(ValueError, match="no .git directory"):
        run_scanners._command("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=True, git_range="a..b")


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="needs the pinned gitleaks binary on PATH")
def test_pr_cannot_hide_a_committed_secret_with_its_own_gitleaksignore(tmp_path):
    def git(*args):
        return subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com",
                               *args], check=True, capture_output=True, text=True).stdout.strip()

    git("init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("demo\n")
    git("add", "."), git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")
    (tmp_path / "config.py").write_text('TOKEN = "ghp_' + "Q7mZ2rX9kL4vT8nB3cW6yH1pD5sF0jGaE2uR" + '"\n')  # fake
    git("add", "."), git("commit", "-q", "-m", "add token")
    leak_commit = git("rev-parse", "HEAD")
    (tmp_path / ".gitleaksignore").write_text(f"{leak_commit}:config.py:github-pat:1\n")
    git("add", "."), git("commit", "-q", "-m", "hide it")
    status, output = run_scanners.run("gitleaks", run_scanners.SCANNERS["gitleaks"], tmp_path, native=True,
                                      git_range=f"{base}..{git('rev-parse', 'HEAD')}")
    assert status["status"] == "ok"
    assert [(leak["File"], leak["Secret"]) for leak in json.loads(output)] == [("config.py", "ghp_****")]


def test_semgrep_pin_is_fully_hash_locked_at_the_runner_version():
    """CI installs Semgrep with pip --require-hashes: every dependency pinned, every pin hashed."""
    lines = (SCANNERS_DIR / "semgrep-pin.txt").read_text().splitlines()
    pins = [(i, line) for i, line in enumerate(lines) if line and not line.startswith((" ", "#"))]
    assert len(pins) > 10  # the whole dependency tree, not just semgrep itself
    assert all("==" in line and lines[i + 1].strip().startswith("--hash=sha256:") for i, line in pins)
    assert f"semgrep=={run_scanners.SCANNERS['semgrep']['version']} \\" in lines
