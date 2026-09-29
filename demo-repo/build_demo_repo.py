"""Build the standalone demo git repository that CommitShield scans.

    python demo-repo/build_demo_repo.py <new-repo-dir>        # create main + vulnerable-demo
    python demo-repo/build_demo_repo.py --fix <repo-dir>      # commit the fixes on vulnerable-demo

Branches:
  main            = demo-repo/app (clean baseline) + CommitShield CI (.github/, .commitshield/)
  vulnerable-demo = main + demo-repo/vulnerable-demo overlay
                    (FAKE token, vulnerable PyYAML/lodash, SQL concat, shell=True, eval)
--fix adds one commit to vulnerable-demo with demo-repo/fixed, which removes every issue.

Push the repo to GitHub and open a PR from vulnerable-demo into main.
"""

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCANNERS = HERE.parent / "scanners"
TOOLING = ["run_scanners.py", "upload.py", "semgrep-pin.txt", "semgrep"]


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def commit_overlay(repo: Path, overlay: Path, message: str) -> None:
    shutil.copytree(overlay, repo, dirs_exist_ok=True)
    git("add", ".", cwd=repo)
    git("commit", "-q", "-m", message, cwd=repo)


def build(target: Path) -> None:
    if target.exists():
        sys.exit(f"{target} already exists; choose a new path")
    shutil.copytree(HERE / "app", target)
    tooling = target / ".commitshield"  # vendored so the workflow works whether or not this repo is public
    tooling.mkdir()
    for item in TOOLING:
        if (SCANNERS / item).is_dir():
            shutil.copytree(SCANNERS / item, tooling / item)
        else:
            shutil.copy2(SCANNERS / item, tooling / item)
    git("init", "-q", "-b", "main", cwd=target)
    git("add", ".", cwd=target)
    git("commit", "-q", "-m", "Clean baseline with CommitShield CI", cwd=target)
    git("checkout", "-q", "-b", "vulnerable-demo", cwd=target)
    commit_overlay(target, HERE / "vulnerable-demo", "Add ping and calc endpoints, GitHub config, pin deps")
    git("checkout", "-q", "main", cwd=target)
    print(f"demo repo ready at {target} (branches: main, vulnerable-demo)")


def fix(repo: Path) -> None:
    git("checkout", "-q", "vulnerable-demo", cwd=repo)
    commit_overlay(repo, HERE / "fixed", "Fix SQL injection, shell=True, eval, hardcoded token and vulnerable deps")
    print("committed the fixes on vulnerable-demo; now run: git push")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fix":
        fix(Path(sys.argv[2]).resolve())
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        build(Path(sys.argv[1]).resolve())
    else:
        sys.exit(__doc__)
