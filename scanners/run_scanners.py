"""Run the pinned scanners against a directory and save their JSON output (stdlib only).

    python run_scanners.py <target-dir> <out-dir> [tool ...]            # Docker images (local dev)
    python run_scanners.py --native <target-dir> <out-dir> [tool ...]   # installed binaries (CI)
    python run_scanners.py --git-range BASE..HEAD ...                   # Gitleaks scans those commits
    python run_scanners.py --install <tool> <bin-dir>                   # download + verify a pinned binary

Writes <out>/<tool>.json and <out>/manifest.json (versions, sources, exit codes, ok/failed).
Scanners only read files; the repository's code is never executed. A few lines of context are
attached to Semgrep/Gitleaks findings, and Gitleaks secrets are masked (first 4 chars + ****)
everywhere before anything is written. Exits 1 if any scanner failed, so callers fail closed.
"""

import argparse
import hashlib
import re
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

RULES = Path(__file__).resolve().parent / "semgrep"
DOCKER_ROOT = "/src"
CONTEXT_LINES = 2
MAX_CONTEXT_FILE_BYTES = 2 * 1024 * 1024
SCAN_TIMEOUT_S = 900  # a hung scanner becomes "failed", so the API fails closed
# BASE..HEAD made of SHAs or ref names; no leading "-" so nothing can be read as a git option.
GIT_RANGE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*\.\.[A-Za-z0-9_][A-Za-z0-9_./-]*$")

# Every scanner is pinned: Docker by digest, native by exact version + release SHA-256. Bump together.
SCANNERS = {
    "semgrep": {
        "version": "1.177.0",
        "image": "semgrep/semgrep:1.177.0@sha256:acaac22ffc7b7cc5926de0751b223bce0b2491c33d18422fa72f632c78d81198",
        "docker_cmd": ["semgrep"],
        "native_source": "pypi:semgrep==1.177.0",  # installed by pip from semgrep-pin.txt
        # Our versioned rules ({rules}) + registry packs.
        "args": ["scan", "--config", "{rules}", "--config", "p/python", "--config", "p/javascript",
                 "--json", "--metrics", "off", "--disable-version-check", "--quiet", "."],
        "version_args": ["--version"],
        "ok_exit_codes": {0},
    },
    "gitleaks": {
        "version": "8.30.1",
        "image": "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
        "docker_cmd": [],
        "release": {
            "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
            "sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
            "member": "gitleaks",
        },
        "args": ["dir", ".", "--report-format", "json", "--report-path", "-", "--exit-code", "0", "--no-banner"],
        "version_args": ["version"],
        "ok_exit_codes": {0},
    },
    "osv-scanner": {
        "version": "2.6.0",
        "image": "ghcr.io/google/osv-scanner:v2.6.0@sha256:afd838850ac1a0fcc15ff4a041dc9ba11123c3f0d2666217a5f0fcf9222b55fa",
        "docker_cmd": [],
        "release": {
            "url": "https://github.com/google/osv-scanner/releases/download/v2.6.0/osv-scanner_linux_amd64",
            "sha256": "ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108",
        },
        "args": ["scan", "source", "--recursive", "--format", "json", "."],
        "version_args": ["--version"],
        "ok_exit_codes": {0, 1, 128},  # 1 = vulnerabilities found, 128 = no lockfiles found
    },
}


def mask(value: str) -> str:
    return value[:4] + "****"


def mask_gitleaks(leaks: list) -> list:
    for leak in leaks:
        secret = leak.get("Secret") or ""
        if secret:
            for field in ("Secret", "Match", "Line"):
                if isinstance(leak.get(field), str):
                    leak[field] = leak[field].replace(secret, mask(secret))
    return leaks


def _inside(root: Path, path: str) -> Path | None:
    """Resolve `path` under `root`, or None if it escapes it (../, absolute paths, or a symlink pointing
    outside the checkout, which a malicious repository could use to exfiltrate runner files)."""
    try:
        resolved = (root / path).resolve(strict=True)
        return resolved if resolved.is_file() and resolved.is_relative_to(root.resolve()) else None
    except (OSError, ValueError, RuntimeError):
        return None


def _context(root: Path, path: str, start: int, end: int, secret: str = "") -> dict | None:
    """A few lines around a finding, read on the runner so the API never needs repository access."""
    target = _inside(root, path)
    if target is None or target.stat().st_size > MAX_CONTEXT_FILE_BYTES:
        return None
    try:
        text = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        return None
    first = max(1, start - CONTEXT_LINES)
    lines = text[first - 1: min(len(text), end + CONTEXT_LINES)][:12]
    if secret:
        lines = [line.replace(secret, mask(secret)) for line in lines]
    return {"start": first, "lines": [line[:300] for line in lines]}


def add_context(name: str, data, root: Path):
    """Attach snippets to Semgrep results and Gitleaks leaks (before Gitleaks masking, so the secret is known)."""
    if name == "semgrep":
        for r in data.get("results") or []:
            ctx = _context(root, r["path"], r["start"]["line"], r.get("end", r["start"])["line"])
            r.setdefault("extra", {})["commitshield_context"] = ctx
    elif name == "gitleaks":
        for leak in data:
            leak["CommitShieldContext"] = _context(root, leak["File"], leak["StartLine"],
                                                   leak.get("EndLine") or leak["StartLine"], leak.get("Secret") or "")
    return data


def relativize_osv(report: dict, root: str) -> dict:
    """OSV reports absolute lockfile paths; make them repo-relative so they don't leak runner paths."""
    for result in report.get("results") or []:
        path = (result.get("source") or {}).get("path")
        if isinstance(path, str) and os.path.isabs(path.replace("\\", "/")):
            result["source"]["path"] = Path(os.path.relpath(path, root)).as_posix()
    return report


def _command(name: str, spec: dict, target: Path, native: bool, version: bool = False,
             git_range: str | None = None) -> tuple[list[str], Path | None]:
    args = spec["version_args"] if version else spec["args"]
    if git_range and name == "gitleaks" and not version:
        if not GIT_RANGE.fullmatch(git_range) or ".." in git_range.replace("..", "", 1):
            raise ValueError(f"refusing suspicious git range {git_range!r}")
        # Every commit in the range, so a secret added and then deleted within a PR is still caught.
        args = ["git", ".", "--log-opts", git_range, *args[2:]]
    if native:
        rules = str(RULES)
        return [shutil.which(name) or name, *(a.replace("{rules}", rules) for a in args)], target
    docker = ["docker", "run", "--rm", "--pull", "missing", "-v", f"{target}:{DOCKER_ROOT}:ro",
              # git refuses repos owned by another uid ("dubious ownership") without this.
              "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
              "-v", f"{RULES}:/rules:ro", "-w", DOCKER_ROOT, spec["image"], *spec["docker_cmd"]]
    return [*docker, *(a.replace("{rules}", "/rules") for a in args)], None


def run(name: str, spec: dict, target: Path, native: bool, git_range: str | None = None) -> tuple[dict, bytes | None]:
    if not native:
        source = spec["image"]
    elif "release" in spec:
        source = f"{spec['release']['url']}@sha256:{spec['release']['sha256']}"
    else:
        source = spec["native_source"]
    status = {"version": spec["version"], "image": source}
    if native:  # Docker pins by digest; for binaries, confirm the installed version is the pinned one.
        cmd, cwd = _command(name, spec, target, native, version=True)
        try:
            reported = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60).stdout
        except OSError:
            reported = ""
        if spec["version"] not in reported:
            sys.stderr.write(f"{name}: expected version {spec['version']}, found {reported.strip()[:80]!r}\n")
            return status | {"exit_code": -1, "status": "failed"}, None

    started = time.monotonic()
    try:
        cmd, cwd = _command(name, spec, target, native, git_range=git_range)
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=SCAN_TIMEOUT_S)
        code, output, stderr = proc.returncode, proc.stdout, proc.stderr
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        code, output, stderr = -1, b"", str(exc).encode()
    status["duration_s"] = round(time.monotonic() - started, 2)
    if name == "osv-scanner" and code == 128 and not output.strip():
        output = b'{"results": []}'
    ok = code in spec["ok_exit_codes"]
    if ok:
        try:
            data = add_context(name, json.loads(output), target)
            if name == "gitleaks":
                data = mask_gitleaks(data)
            if name == "osv-scanner":
                data = relativize_osv(data, DOCKER_ROOT if not native else str(target))
            output = json.dumps(data, indent=1).encode()
        except (ValueError, AttributeError, TypeError, KeyError):
            ok = False
    if code == -1 and not ok:
        stderr = stderr or b"timed out or could not start"
    if not ok:
        sys.stderr.write(f"{name} failed (exit {code}):\n{stderr.decode(errors='replace')[-2000:]}\n")
    return status | {"exit_code": code, "status": "ok" if ok else "failed"}, output if ok else None


def install(name: str, bin_dir: Path) -> None:
    release = SCANNERS[name]["release"]
    with urllib.request.urlopen(release["url"], timeout=120) as r:
        blob = r.read()
    digest = hashlib.sha256(blob).hexdigest()
    if digest != release["sha256"]:
        sys.exit(f"{name}: SHA-256 mismatch ({digest}); refusing to install")
    if "member" in release:
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            blob = tar.extractfile(release["member"]).read()
    bin_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=bin_dir, delete=False) as tmp:
        tmp.write(blob)
    os.chmod(tmp.name, 0o755)
    os.replace(tmp.name, bin_dir / name)
    print(f"installed {name} {SCANNERS[name]['version']} (sha256 verified) to {bin_dir}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--native", action="store_true", help="run installed binaries instead of Docker images")
    parser.add_argument("--install", metavar="TOOL", choices=[n for n, s in SCANNERS.items() if "release" in s])
    parser.add_argument("--git-range", metavar="BASE..HEAD",
                        help="Gitleaks scans these commits (needs full history) instead of the working tree")
    parser.add_argument("paths", nargs="+", help="<target> <out> [tool ...], or <bin-dir> with --install")
    args = parser.parse_args()
    if args.install:
        install(args.install, Path(args.paths[0]).expanduser())
        return 0
    if len(args.paths) < 2:
        parser.error("need <target-dir> <out-dir>")
    target, out, tools = Path(args.paths[0]).resolve(), Path(args.paths[1]).resolve(), args.paths[2:] or list(SCANNERS)
    unknown = set(tools) - set(SCANNERS)
    if unknown:
        parser.error(f"unknown scanner(s): {', '.join(sorted(unknown))}")

    out.mkdir(parents=True, exist_ok=True)
    manifest = {"scanners": {}}
    for name in tools:
        manifest["scanners"][name], output = run(name, SCANNERS[name], target, args.native, args.git_range)
        if output is not None:
            (out / f"{name}.json").write_bytes(output)
        print(f"{name}: {manifest['scanners'][name]['status']}")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return 0 if all(s["status"] == "ok" for s in manifest["scanners"].values()) else 1


if __name__ == "__main__":
    sys.exit(main())
