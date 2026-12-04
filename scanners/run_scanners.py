"""Run the pinned scanners against a directory and save their JSON output (stdlib only).

    python run_scanners.py <target-dir> <out-dir> [tool ...]            # Docker images (local dev)
    python run_scanners.py --native <target-dir> <out-dir> [tool ...]   # installed binaries (CI)
    python run_scanners.py --git-range BASE..HEAD ...                   # Gitleaks scans those commits
    python run_scanners.py --install <tool> <bin-dir>                   # download + verify a pinned binary

Writes <out>/<tool>.json and <out>/manifest.json (versions, sources, exit codes, ok/failed, stderr).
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
CONFIG = Path(__file__).resolve().parent / "config"
DOCKER_ROOT = "/src"
CONTEXT_LINES = 2
MAX_CONTEXT_FILE_BYTES = 2 * 1024 * 1024
NONCE = os.urandom(8).hex()  # per run, so a repository can't ship a file with this name
SCAN_TIMEOUT_S = 900  # a hung scanner becomes "failed", so the API fails closed
MAX_LOG_CHARS = 64 * 1024  # stderr / failed stdout kept in the manifest: the tail, where errors are
# BASE..HEAD made of SHAs or ref names; no leading "-" so nothing can be read as a git option.
GIT_RANGE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*\.\.[A-Za-z0-9_][A-Za-z0-9_./-]*$")

# Every scanner is pinned: Docker by digest, native by exact version + release SHA-256. Bump together.
SCANNERS = {
    "semgrep": {
        "version": "1.177.0",
        "image": "semgrep/semgrep:1.177.0@sha256:acaac22ffc7b7cc5926de0751b223bce0b2491c33d18422fa72f632c78d81198",
        "docker_cmd": ["semgrep"],
        "native_source": "pypi:semgrep==1.177.0",  # installed by pip from semgrep-pin.txt
        # Only our versioned rules by default ({registry} adds opt-in packs). Suppressions inside the scanned
        # repo are ignored: nosemgrep comments (--disable-nosem) and its .semgrepignore files (a random,
        # nonexistent ignore-file name). Rule IDs stay unprefixed (--no-rewrite-rule-ids).
        # No --exclude: the checkout is the pull request's content, so any excluded path (even a vendored
        # tooling dir) is a place a PR could hide code that the app then imports.
        "args": ["scan", "--config", "{rules}", "{registry}", "--json", "--metrics", "off",
                 "--disable-version-check", "--quiet", "--disable-nosem", "--no-rewrite-rule-ids",
                 "--x-semgrepignore-filename={nonce}", "."],
        "version_args": ["--version", "--disable-version-check"],  # no call to semgrep.dev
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
        # Our config (built-in rules only) and an empty ignore file, so the scanned repo's .gitleaks.toml,
        # .gitleaksignore and gitleaks:allow comments can't hide a secret.
        # Gitleaks also reads .gitleaksignore from its working directory, so it runs from OUTSIDE the
        # checkout and scans it by absolute path ({source}); paths are made repo-relative afterwards.
        "args": ["dir", "{source}", "--report-format", "json", "--report-path", "-", "--exit-code", "0", "--no-banner",
                 "--config", "{config}/gitleaks.toml", "--gitleaks-ignore-path", "{config}/.gitleaksignore",
                 "--ignore-gitleaks-allow"],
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
        # --config overrides any osv-scanner.toml in the scanned repo (which could ignore vulnerabilities).
        "args": ["scan", "source", "--recursive", "--format", "json", "--config", "{config}/osv-scanner.toml", "."],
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


def relativize_gitleaks(leaks: list, root: str) -> list:
    """Gitleaks reports absolute paths when scanning by absolute path; make File/Fingerprint repo-relative."""
    prefix = Path(root).as_posix().rstrip("/") + "/"
    for leak in leaks:
        for field in ("File", "Fingerprint"):
            value = leak.get(field)
            if isinstance(value, str):
                value = value.replace("\\", "/")
                leak[field] = value[len(prefix):] if value.startswith(prefix) else value
    return leaks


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
        # Gitleaks' git mode also loads <source>/.gitleaksignore (no flag turns that off), which the PR controls.
        # Pointing it at the .git directory reads the same history from a place no PR content can write to.
        if not (target / ".git").is_dir():
            raise ValueError(f"{target} has no .git directory; --git-range needs a regular clone")
        args = ["git", "{source}/.git", "--log-opts", git_range, *args[2:]]
    packs = registry_packs() if name == "semgrep" and not version else {}
    outside = name == "gitleaks"  # see the gitleaks args comment
    if native:
        paths = {"rules": str(RULES), "config": str(CONFIG), "source": str(target)}
        registry = [x for pack in packs.values() for x in ("--config", str(pack["path"]))]
        return [shutil.which(name) or name, *_expand(args, paths, registry)], CONFIG if outside else target
    docker = ["docker", "run", "--rm", "--pull", "missing", "-v", f"{target}:{DOCKER_ROOT}:ro",
              # git refuses repos owned by another uid ("dubious ownership") without this.
              "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
              "-v", f"{RULES}:/rules:ro", "-v", f"{CONFIG}:/cs-config:ro"]
    registry = []
    for i, pack in enumerate(packs.values()):
        docker += ["-v", f"{pack['path']}:/registry/{i}.yml:ro"]
        registry += ["--config", f"/registry/{i}.yml"]
    docker += ["-w", "/tmp" if outside else DOCKER_ROOT, spec["image"], *spec["docker_cmd"]]
    return [*docker, *_expand(args, {"rules": "/rules", "config": "/cs-config", "source": DOCKER_ROOT}, registry)], None


def _check_git_range(target: Path, git_range: str) -> None:
    """Gitleaks logs an unresolvable range as an error yet reports "no leaks" and exits 0, which would pass a PR
    whose history was never scanned (a shallow checkout, a missing base commit). Resolve it first: fail closed."""
    probe = subprocess.run(["git", "-C", str(target), "rev-list", "--count", git_range],
                           capture_output=True, text=True, timeout=60)
    if probe.returncode != 0:
        raise ValueError(f"cannot read commit range {git_range}: {probe.stderr.strip()[:300]}")


def _expand(args: list[str], paths: dict[str, str], registry: list[str]) -> list[str]:
    out = []
    for a in args:
        if a == "{registry}":
            out += registry
        else:
            out.append(a.replace("{rules}", paths["rules"]).replace("{config}", paths["config"])
                        .replace("{source}", paths.get("source", "."))
                        .replace("{nonce}", f".commitshield-no-ignore-{NONCE}"))
    return out


_registry_cache: dict[str, dict] | None = None


def registry_packs() -> dict[str, dict]:
    """Opt-in Semgrep registry packs (COMMITSHIELD_SEMGREP_REGISTRY="p/python,p/javascript"). Each is
    downloaded once and its SHA-256 recorded in the manifest, so the exact rules used by a scan are known."""
    global _registry_cache
    if _registry_cache is None:
        _registry_cache = {}
        for pack in filter(None, (p.strip() for p in os.environ.get("COMMITSHIELD_SEMGREP_REGISTRY", "").split(","))):
            if not re.fullmatch(r"p/[a-z0-9-]+", pack):
                raise ValueError(f"unsupported registry pack {pack!r}")
            with urllib.request.urlopen(f"https://semgrep.dev/c/{pack}", timeout=60) as r:
                blob = r.read()
            path = Path(tempfile.gettempdir()) / f"commitshield-{pack.replace('/', '-')}.yml"
            path.write_bytes(blob)
            _registry_cache[pack] = {"path": path, "sha256": hashlib.sha256(blob).hexdigest()}
    return _registry_cache


def run(name: str, spec: dict, target: Path, native: bool, git_range: str | None = None) -> tuple[dict, bytes | None]:
    if not native:
        source = spec["image"]
    elif "release" in spec:
        source = f"{spec['release']['url']}@sha256:{spec['release']['sha256']}"
    else:
        source = spec["native_source"]
    status = {"version": spec["version"], "image": source}
    if name == "semgrep":
        status["rules_sha256"] = {"commitshield": hashlib.sha256(
            b"".join(p.read_bytes() for p in sorted(RULES.glob("*.yml")))).hexdigest()}
    if native:  # Docker pins by digest; for binaries, confirm the installed version is the pinned one.
        cmd, cwd = _command(name, spec, target, native, version=True)
        try:
            reported = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):  # recorded as failed below, so the API fails closed
            reported = ""
        if spec["version"] not in reported:
            sys.stderr.write(f"{name}: expected version {spec['version']}, found {reported.strip()[:80]!r}\n")
            return status | {"exit_code": -1, "status": "failed"}, None

    started = time.monotonic()
    try:
        cmd, cwd = _command(name, spec, target, native, git_range=git_range)  # validates the range's format
        if git_range and name == "gitleaks":
            _check_git_range(target, git_range)
        if name == "semgrep":
            status["rules_sha256"] |= {pack: info["sha256"] for pack, info in registry_packs().items()}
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
            data = json.loads(output)
            if name == "gitleaks":
                data = relativize_gitleaks(data, DOCKER_ROOT if not native else str(target))
            data = add_context(name, data, target)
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
    status |= {"exit_code": code, "status": "ok" if ok else "failed"}
    # Shown in the dashboard's raw output view (the API masks secrets again before storing it).
    if stderr.strip():
        status["stderr"] = stderr.decode(errors="replace")[-MAX_LOG_CHARS:]
    # A failed run's stdout often says why (Semgrep prints its errors as JSON). Never Gitleaks': unparsed,
    # the secrets in it can't be masked.
    if not ok and name != "gitleaks" and output.strip():
        status["stdout"] = output.decode(errors="replace")[-MAX_LOG_CHARS:]
    return status, output if ok else None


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
