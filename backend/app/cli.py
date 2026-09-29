"""Admin CLI for use before GitHub OAuth is set up. Both commands are audited.

    docker compose exec backend python -m app.cli session <github_user_id>   # print a session JWT
    docker compose exec backend python -m app.cli ci-token <owner/repo>       # issue a repo CI token
    docker compose exec backend python -m app.cli purge                       # apply retention
"""

import argparse
from datetime import UTC, datetime

from sqlalchemy import select

from app.audit import audit
from app.auth import issue_session, new_ci_token
from app.db import SessionLocal
from app.models import Repository, User
from app.retention import purge


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("session", help="print a session JWT for a user").add_argument("github_user_id", type=int)
    sub.add_parser("ci-token", help="issue a new CI upload token for a repository").add_argument("repository")
    sub.add_parser("purge", help="delete scan history past each repository's retention (run daily via cron)")
    args = parser.parse_args()

    with SessionLocal() as db:
        if args.command == "purge":
            scans, findings = purge(db, datetime.now(UTC))
            audit(db, None, "retention.purged", "system", "retention", scans_deleted=scans,
                  findings_deleted=findings, via="cli")
            output = f"deleted {scans} scans and {findings} findings"
        elif args.command == "session":
            user = db.scalar(select(User).where(User.github_user_id == args.github_user_id))
            if user is None:
                parser.exit(1, "no such user (run python -m app.seed first?)\n")
            audit(db, user.id, "auth.session_issued_cli", "user", user.id)
            output = issue_session(user.id)
        else:
            repo = db.scalar(select(Repository).where(Repository.full_name == args.repository))
            if repo is None:
                parser.exit(1, "no such repository\n")
            output, repo.ci_token_hash = new_ci_token()
            audit(db, None, "repository.ci_token_rotated", "repository", repo.id, via="cli")
        db.commit()
    print(output)


if __name__ == "__main__":
    main()
