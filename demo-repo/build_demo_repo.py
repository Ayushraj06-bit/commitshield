"""Build the standalone demo git repository that CommitShield scans.

    python demo-repo/build_demo_repo.py <new-repo-dir>        # create main + vulnerable-demo
    python demo-repo/build_demo_repo.py --fix <repo-dir>      # rewrite vulnerable-demo without the issues

Branches:
  main            = demo-repo/app (clean baseline) + CommitShield CI (.github/, .commitshield/)
  vulnerable-demo = main + demo-repo/vulnerable-demo overlay
                    (FAKE token, vulnerable PyYAML/lodash, SQL concat, shell=True, eval)
--fix rewrites vulnerable-demo as one clean commit (demo-repo/fixed), removing every issue including
the token from branch history. Push it with `git push --force-with-lease`.

Push the repo to GitHub and open a PR from vulnerable-demo into main.
"""

import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCANNERS = HERE.parent / "scanners"
TOOLING = ["run_scanners.py", "upload.py", "semgrep-pin.txt", "semgrep", "config"]


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def commit_overlay(repo: Path, overlay: Path, message: str) -> None:
    # shutil.copy, not the default copy2: a same-size file that keeps the original's timestamp looks unchanged to
    # git, which then silently skips it (PyYAML==6.0.3 -> 5.3.1 was dropped that way).
    shutil.copytree(overlay, repo, dirs_exist_ok=True, copy_function=shutil.copy)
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
    """Rewrite vulnerable-demo as ONE clean commit on top of main. Deleting the token in a new commit is not
    enough: Gitleaks scans every commit in the PR, and a pushed secret stays readable in history."""
    git("checkout", "-q", "vulnerable-demo", cwd=repo)
    git("reset", "-q", "--soft", "main", cwd=repo)
    commit_overlay(repo, HERE / "fixed", "Add ping and calc endpoints safely; token from environment; patched deps")
    print("vulnerable-demo rewritten without the secret; now run: git push --force-with-lease")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fix":
        fix(Path(sys.argv[2]).resolve())
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        build(Path(sys.argv[1]).resolve())
    else:
        sys.exit(__doc__)
