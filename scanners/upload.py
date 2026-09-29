"""Merge the per-scanner outputs, upload them to CommitShield, and report the decision (stdlib only).

    COMMITSHIELD_API_URL=https://... python upload.py <artifacts-dir>

Auth: in GitHub Actions with `permissions: id-token: write`, a GitHub OIDC token is requested automatically
(preferred: no stored secret). Otherwise set COMMITSHIELD_TOKEN=cst_... (a per-repository CI token).

<artifacts-dir> holds one sub-directory per scanner job, each with <tool>.json and manifest.json.
A scanner without output is simply left out; the API then fails closed on protected branches.
Exit codes: 0 = PASS/WARN, 1 = BLOCK or upload failure.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TOOLS = ("semgrep", "gitleaks", "osv-scanner")
RETRYABLE = {429, 500, 502, 503, 504}


def load_results(root: Path) -> tuple[dict, dict]:
    manifest, results = {"scanners": {}}, {}
    for path in sorted(root.glob("*/manifest.json")):
        manifest["scanners"].update(json.loads(path.read_text())["scanners"])
    for tool in TOOLS:
        for path in sorted(root.glob(f"*/{tool}.json")):
            results[tool] = json.loads(path.read_text())
    return manifest, results


def scan_context(env: dict) -> dict:
    event_name = env["GITHUB_EVENT_NAME"]
    if event_name in ("pull_request", "pull_request_target"):
        pr = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())["pull_request"]
        # Report on the PR head commit (what the check run attaches to), not the merge commit.
        return {"scan_type": "pull_request", "commit_sha": pr["head"]["sha"], "branch": pr["head"]["ref"],
                "base_branch": pr["base"]["ref"], "pr_number": pr["number"]}
    return {"scan_type": "push" if event_name == "push" else "manual", "commit_sha": env["GITHUB_SHA"],
            "branch": env["GITHUB_REF_NAME"]}


def build_payload(root: Path, env: dict) -> dict:
    manifest, results = load_results(root)
    return {"repository": env["GITHUB_REPOSITORY"], **scan_context(env), "manifest": manifest, "results": results}


def oidc_token(env: dict) -> str | None:
    """Ask the Actions runtime for a GitHub OIDC token (needs `permissions: id-token: write`)."""
    url, bearer = env.get("ACTIONS_ID_TOKEN_REQUEST_URL"), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        return None
    audience = urllib.parse.quote(env.get("COMMITSHIELD_OIDC_AUDIENCE", "commitshield"))
    request = urllib.request.Request(f"{url}&audience={audience}", headers={"Authorization": f"bearer {bearer}"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)["value"]


def post(api_url: str, token: str, payload: dict, attempts: int = 3) -> dict:
    """POST with retries. Safe to retry: the API is idempotent on repository + commit + scan type."""
    request = urllib.request.Request(
        api_url.rstrip("/") + "/api/scans/results", data=json.dumps(payload).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:500].decode(errors="replace")
            if exc.code not in RETRYABLE or attempt == attempts - 1:
                raise RuntimeError(f"HTTP {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            if attempt == attempts - 1:
                raise RuntimeError(f"cannot reach {api_url}: {exc.reason}") from None
        time.sleep(5 * (attempt + 1))
    raise AssertionError("unreachable")


def report(result: dict) -> str:
    d = result["decision"]
    decided = f", decided by `{d['decisive_rule']}`" if d["decisive_rule"] else ""
    lines = [f"## CommitShield: {d['decision']}", "",
             f"Policy `{d['policy_name']}` v{d['policy_version']}{decided}, risk score {d['risk_score']}, "
             f"scan #{result['scan_id']}, check run: {result.get('check_run', 'n/a')}.", ""]
    lines += [f"- **{r['effect']}** `{r['rule']}`: {r['explanation']}" for r in d["decision_reasons"]]
    return "\n".join(lines) + "\n"


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    env = dict(os.environ)
    api_url = env.get("COMMITSHIELD_API_URL")
    try:
        token = env.get("COMMITSHIELD_TOKEN") or oidc_token(env)
    except (urllib.error.URLError, ValueError, KeyError) as exc:
        print(f"::error::Could not get a GitHub OIDC token: {exc}")
        return 1
    if not api_url or not token:
        print("::error::Set the COMMITSHIELD_API_URL repository variable, and give the job "
              "`permissions: id-token: write` (or set a COMMITSHIELD_TOKEN secret).")
        return 1
    try:
        result = post(api_url, token, build_payload(Path(sys.argv[1]), env))
    except RuntimeError as exc:
        print(f"::error::CommitShield upload failed: {exc}")
        return 1
    text = report(result)
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as f:
            f.write(f"decision={result['decision']['decision']}\n")
    if result["decision"]["decision"] == "BLOCK":
        print("::error::CommitShield decision is BLOCK. See the CommitShield check for reasons.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
