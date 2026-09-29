"""CommitShield evaluation: end-to-end run on the demo corpus plus measurements, written as Markdown.

    python scripts/evaluate.py [--out docs/evaluation.md] [--api http://127.0.0.1:8000]

Needs Docker and the Compose stack running (docker compose up -d). Stdlib only.
Steps:
  1. build the demo repo (main + vulnerable-demo) in a temp dir
  2. scan main (push), vulnerable-demo (PR) and the fixed PR with the pinned scanners (Docker mode;
     Gitleaks scans the PR's commit range), upload each through scanners/upload.py like CI does
  3. check the end-to-end story: vulnerable PR -> BLOCK, fixed PR -> PASS, main -> PASS
  4. score findings against demo-repo/labels.json (TP / FP / FN)
  5. time scanners, ingestion and API responses; run the policy test matrix; record versions and repo size
"""

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scanners"), str(ROOT / "demo-repo")]
import build_demo_repo  # noqa: E402
import run_scanners  # noqa: E402
import upload  # noqa: E402

REPO = "commitshield-demo/demo-repo"  # seeded by `python -m app.seed`


def sh(*cmd: str, cwd: Path | None = None) -> str:
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def compose(*args: str) -> str:
    return sh("docker", "compose", "exec", "-T", "backend", *args, cwd=ROOT)


def get(api: str, path: str, token: str) -> tuple[object, float]:
    request = urllib.request.Request(api + path, headers={"Authorization": f"Bearer {token}"})
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=30) as response:
        body = json.load(response)
    return body, (time.perf_counter() - started) * 1000


def scan(repo: Path, out: Path, git_range: str | None) -> dict:
    """Run each scanner like the CI matrix does (one artifact directory per scanner). Returns durations."""
    durations = {}
    for tool, spec in run_scanners.SCANNERS.items():
        job = out / f"commitshield-{tool}"
        job.mkdir(parents=True)
        status, output = run_scanners.run(tool, spec, repo, native=False, git_range=git_range)
        if output is not None:
            (job / f"{tool}.json").write_bytes(output)
        (job / "manifest.json").write_text(json.dumps({"scanners": {tool: status}}))
        durations[tool] = status["duration_s"]
        if status["status"] != "ok":
            raise SystemExit(f"{tool} failed during evaluation")
    return durations


def upload_state(api: str, token: str, repo: Path, out: Path, pr: bool, tmp: Path) -> tuple[dict, float]:
    head = sh("git", "rev-parse", "HEAD", cwd=repo)
    event = tmp / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 1, "head": {"sha": head, "ref": "vulnerable-demo"},
                                                  "base": {"ref": "main"}}}))
    env = {"GITHUB_EVENT_NAME": "pull_request" if pr else "push", "GITHUB_EVENT_PATH": str(event),
           "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": head, "GITHUB_REF_NAME": "main"}
    payload = upload.build_payload(out, env)
    started = time.perf_counter()
    result = upload.post(api, token, payload)
    return result, (time.perf_counter() - started) * 1000


def score(findings: list[dict], labels: dict) -> dict:
    code = [f for f in findings if not f["package"]]
    deps = [f for f in findings if f["package"]]
    matched_code, missed_code = [], []
    for label in labels["code"]:
        hit = next((f for f in code if f["source_tool"] == label["tool"] and f["file_path"] == label["file"]
                    and f["line_start"] == label["line"] and f["rule_id"].endswith(label["rule"])), None)
        (matched_code if hit else missed_code).append(label)
    fp_code = [f for f in code if not any(
        f["source_tool"] == l["tool"] and f["file_path"] == l["file"] and f["line_start"] == l["line"]
        and f["rule_id"].endswith(l["rule"]) for l in labels["code"])]
    labelled_pkgs = {(d["package"], d["version"]) for d in labels["dependencies"]}
    found_pkgs = {(f["package"], f["package_version"]) for f in deps}
    return {
        "tp": len(matched_code) + len(labelled_pkgs & found_pkgs),
        "fn": len(missed_code) + len(labelled_pkgs - found_pkgs),
        "fp": len(fp_code) + len(found_pkgs - labelled_pkgs),
        "missed": [l["issue"] for l in missed_code] + [f"{p}@{v}" for p, v in labelled_pkgs - found_pkgs],
        "unexpected": [f"{f['rule_id']} at {f['file_path']}:{f['line_start']}" for f in fp_code]
                      + [f"{p}@{v}" for p, v in found_pkgs - labelled_pkgs],
        "advisories": len(deps),
    }


def repo_size(repo: Path) -> dict:
    files = [p for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts and ".commitshield" not in p.parts]
    return {"files": len(files), "bytes": sum(p.stat().st_size for p in files),
            "lines": sum(len(p.read_bytes().splitlines()) for p in files)}


def pct(n: float) -> str:
    return f"{n * 100:.0f}%"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--out", default=str(ROOT / "docs" / "evaluation.md"))
    parser.add_argument("--api-samples", type=int, default=30)
    args = parser.parse_args()
    labels = json.loads((ROOT / "demo-repo" / "labels.json").read_text())["states"]

    compose("python", "-m", "app.seed")
    ci_token = compose("python", "-m", "app.cli", "ci-token", REPO).splitlines()[-1]
    admin_id = next(line.split("=", 1)[1].strip() for line in (ROOT / ".env").read_text().splitlines()
                    if line.startswith("SEED_ADMIN_GITHUB_ID="))
    session = compose("python", "-m", "app.cli", "session", admin_id).splitlines()[-1]

    states, e2e_started = {}, time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        repo = tmp / "demo"
        build_demo_repo.build(repo)
        plan = [("main", "main", None, False), ("vulnerable-demo", "vulnerable-demo", "main..vulnerable-demo", True),
                ("fixed", None, "main..vulnerable-demo", True)]
        for state, branch, git_range, pr in plan:
            if branch:
                sh("git", "checkout", "-q", branch, cwd=repo)
            else:
                build_demo_repo.fix(repo)
            started = time.perf_counter()
            durations = scan(repo, tmp / f"out-{state}", git_range)
            scan_wall = time.perf_counter() - started
            result, ingest_ms = upload_state(args.api, ci_token, repo, tmp / f"out-{state}", pr, tmp)
            findings, _ = get(args.api, f"/api/scans/{result['scan_id']}/findings?page_size=200", session)
            states[state] = {"decision": result["decision"]["decision"], "rule": result["decision"]["decisive_rule"],
                             "risk": result["decision"]["risk_score"], "scan_id": result["scan_id"],
                             "durations": durations, "scan_wall_s": scan_wall, "ingest_ms": ingest_ms,
                             "score": score(findings["items"], labels[state]), "size": repo_size(repo),
                             "commits": int(sh("git", "rev-list", "--count", "main..HEAD", cwd=repo) or 0)}
    e2e_s = time.perf_counter() - e2e_started

    scan_id = states["vulnerable-demo"]["scan_id"]
    endpoints = ["/api/health", "/api/dashboard/summary", "/api/repositories", f"/api/scans/{scan_id}",
                 f"/api/scans/{scan_id}/findings", f"/api/scans/{scan_id}/decision"]
    timings = {}
    for path in endpoints:
        samples = sorted(get(args.api, path, session)[1] for _ in range(args.api_samples))
        timings[path] = (statistics.median(samples), samples[int(len(samples) * 0.95) - 1])

    matrix = compose("pytest", "-q", "tests/test_engine.py", "-k", "test_policy_matrix")
    matrix_line = matrix.splitlines()[-1]
    suite = compose("pytest", "-q").splitlines()[-1]
    frontend = subprocess.run("npx vitest run --reporter=dot", cwd=ROOT / "frontend", shell=True,
                              capture_output=True, text=True).stdout.strip().splitlines()
    frontend_line = next((line.strip() for line in reversed(frontend) if "Tests" in line), "not run")

    ok = (states["vulnerable-demo"]["decision"] == "BLOCK" and states["fixed"]["decision"] == "PASS"
          and states["main"]["decision"] == "PASS")
    totals = {k: sum(s["score"][k] for s in states.values()) for k in ("tp", "fp", "fn")}
    precision = totals["tp"] / max(1, totals["tp"] + totals["fp"])
    recall = totals["tp"] / max(1, totals["tp"] + totals["fn"])
    versions = {t: s["version"] for t, s in run_scanners.SCANNERS.items()}
    size = states["vulnerable-demo"]["size"]

    lines = [
        "# CommitShield evaluation report",
        "",
        f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC by `scripts/evaluate.py` on {platform.system()} "
        f"{platform.release()}, {os.cpu_count()} CPUs, Docker scanners, API at {args.api}.",
        "",
        "## End-to-end: PR with seeded issues → BLOCK → fix → PASS",
        "",
        f"**Result: {'PASSED' if ok else 'FAILED'}** in {e2e_s:.0f} s wall time (3 full scan + upload cycles).",
        "",
        "| State | Event | Decision | Decisive rule | Risk | Scan time (s) | Ingestion (ms) |",
        "|---|---|---|---|---|---|---|",
        *(f"| {name} | {'PR' if name != 'main' else 'push'} | **{s['decision']}** | {s['rule'] or '-'} | {s['risk']} "
          f"| {s['scan_wall_s']:.1f} | {s['ingest_ms']:.0f} |" for name, s in states.items()),
        "",
        "Per-scanner time (s): " + "; ".join(
            f"{name}: " + ", ".join(f"{t} {d:.1f}" for t, d in s["durations"].items()) for name, s in states.items()),
        "",
        "Scan time is the three scanners run one after another in Docker on this machine (CI runs them in",
        "parallel jobs, each also paying install/checkout time). Ingestion = the upload POST round trip:",
        "validation, normalization, dedup, policy evaluation and database writes.",
        "",
        "## Detection on the labelled demo corpus",
        "",
        f"Labels: `demo-repo/labels.json`: 4 seeded code issues + 2 vulnerable packages in `vulnerable-demo`;",
        "`main` and `fixed` must be clean.",
        "",
        "| State | TP | FP | FN | Dependency advisories reported | Notes |",
        "|---|---|---|---|---|---|",
        *(f"| {name} | {s['score']['tp']} | {s['score']['fp']} | {s['score']['fn']} | {s['score']['advisories']} | "
          f"{'; '.join(['missed: ' + ', '.join(s['score']['missed'])] if s['score']['missed'] else []) or ''}"
          f"{('unexpected: ' + ', '.join(s['score']['unexpected'])) if s['score']['unexpected'] else ''} |"
          for name, s in states.items()),
        "",
        f"On this corpus: precision {pct(precision)}, recall {pct(recall)} "
        f"({totals['tp']} TP, {totals['fp']} FP, {totals['fn']} FN).",
        "",
        "> These numbers only say the pipeline finds the issues it was built to demonstrate. The corpus is tiny",
        "> and was written by us, and one Semgrep rule set (`scanners/semgrep/commitshield.yml`) was written for",
        "> it. They are **not** a measure of real-world detection accuracy.",
        "",
        "## API response times",
        "",
        f"{args.api_samples} sequential requests each, authenticated, local Docker, warm cache.",
        "",
        "| Endpoint | p50 (ms) | p95 (ms) |",
        "|---|---|---|",
        *(f"| `{path}` | {p50:.1f} | {p95:.1f} |" for path, (p50, p95) in timings.items()),
        "",
        "## Tests",
        "",
        f"- Policy test matrix: `{matrix_line}`",
        f"- Full backend suite: `{suite}`",
        f"- Frontend (Vitest + React Testing Library): `{frontend_line}`",
        "",
        "## Tool versions and corpus size",
        "",
        "| Scanner | Version |",
        "|---|---|",
        *(f"| {tool} | {v} |" for tool, v in versions.items()),
        "",
        f"Demo repository (vulnerable state, excluding `.git` and `.commitshield`): {size['files']} files, "
        f"{size['lines']} lines, {size['bytes']:,} bytes; the PR has {states['vulnerable-demo']['commits']} commit(s).",
        "",
        "## Limitations",
        "",
        "- **Detection quality** depends entirely on the three scanners and their rule sets. CommitShield adds",
        "  normalization, dedup and policy; it does not improve what the scanners can see.",
        "- **Tiny, self-made corpus.** Six labelled issues can't estimate false-positive or false-negative rates",
        "  on real code. A real evaluation would need an independent labelled benchmark (e.g. OWASP Benchmark,",
        "  seeded-secret corpora, historical CVE-introducing commits).",
        "- **Registry Semgrep packs** are fetched at scan time, so their results can drift between runs.",
        "- **Advisory data changes daily**: OSV results for the same lockfile grow over time, which is why",
        "  dependencies are labelled per package, not per advisory.",
        "- **Timings are from one developer laptop**, over Docker Desktop, sequentially; they are indicative only.",
        "- See `docs/threat-model.md` for the security limitations (write access to scanned repos, stateless sessions).",
        "",
    ]
    Path(args.out).write_text("\n".join(lines), encoding="utf-8")
    print(f"end-to-end {'PASSED' if ok else 'FAILED'}; report written to {args.out}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
