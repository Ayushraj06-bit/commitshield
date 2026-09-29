"""End-to-end test: PR with seeded issues -> scan -> BLOCK -> fix -> PASS, against the running stack.

    python scripts/e2e.py

It runs the full evaluation (scripts/evaluate.py) and exits non-zero unless the vulnerable PR is blocked, the
fixed PR passes and main passes. The Markdown report goes to the system temp directory, not docs/.
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate  # noqa: E402

if __name__ == "__main__":
    sys.argv = [sys.argv[0], "--out", str(Path(tempfile.gettempdir()) / "commitshield-e2e.md"), "--api-samples", "3"]
    sys.exit(evaluate.main())
