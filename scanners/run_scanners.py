"""Run the pinned scanners against a directory and save their JSON output (stdlib only).

    python run_scanners.py <target-dir> <out-dir> [tool ...]            # Docker images (local dev)
    python run_scanners.py --native <target-dir> <out-dir> [tool ...]   # installed binaries (CI)
    python run_scanners.py --install <tool> <bin-dir>                   # download + verify a pinned binary

Writes <out>/<tool>.json and <out>/manifest.json (versions, sources, exit codes, ok/failed).
Scanners only read files; the repository's code is never executed. Gitleaks secrets are masked
(first 4 chars + ****) before anything is written. Exits 1 if any scanner failed, so callers fail closed.
"""

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

RULES = Path(__file__).resolve().parent / "semgrep"
DOCKER_ROOT = "/src"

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


def relativize_osv(report: dict, root: str) -> dict:
    """OSV reports absolute lockfile paths; make them repo-relative so they don't leak runner paths."""
    for result in report.get("results") or []:
        path = (result.get("source") or {}).get("path")
        if isinstance(path, str) and os.path.isabs(path.replace("\\", "/")):
            result["source"]["path"] = Path(os.path.relpath(path, root)).as_posix()
    return report


def _command(name: str, spec: dict, target: Path, native: bool, version: bool = False) -> tuple[list[str], Path | None]:
    args = spec["version_args"] if version else spec["args"]
    if native:
        rules = str(RULES)
        return [shutil.which(name) or name, *(a.replace("{rules}", rules) for a in args)], target
    docker = ["docker", "run", "--rm", "--pull", "missing", "-v", f"{target}:{DOCKER_ROOT}:ro",
              "-v", f"{RULES}:/rules:ro", "-w", DOCKER_ROOT, spec["image"], *spec["docker_cmd"]]
    return [*docker, *(a.replace("{rules}", "/rules") for a in args)], None


def run(name: str, spec: dict, target: Path, native: bool) -> tuple[dict, bytes | None]:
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

    cmd, cwd = _command(name, spec, target, native)
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=900)
        code, output, stderr = proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        code, output, stderr = -1, b"", str(exc).encode()
    if name == "osv-scanner" and code == 128 and not output.strip():
        output = b'{"results": []}'
    ok = code in spec["ok_exit_codes"]
    if ok:
        try:
            data = json.loads(output)
            if name == "gitleaks":
                data = mask_gitleaks(data)
            if name == "osv-scanner":
                data = relativize_osv(data, DOCKER_ROOT if not native else str(target))
            output = json.dumps(data, indent=1).encode()
        except (ValueError, AttributeError, TypeError):
            ok = False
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
        manifest["scanners"][name], output = run(name, SCANNERS[name], target, args.native)
        if output is not None:
            (out / f"{name}.json").write_bytes(output)
        print(f"{name}: {manifest['scanners'][name]['status']}")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return 0 if all(s["status"] == "ok" for s in manifest["scanners"].values()) else 1


if __name__ == "__main__":
    sys.exit(main())
