"""Admin CLI for use before GitHub OAuth is set up. Both commands are audited.

    docker compose exec backend python -m app.cli session <github_user_id>   # print a session JWT
    docker compose exec backend python -m app.cli ci-token <owner/repo>       # issue a repo CI token
"""

import argparse

from sqlalchemy import select

from app.audit import audit
from app.auth import issue_session, new_ci_token
from app.db import SessionLocal
from app.models import Repository, User


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("session", help="print a session JWT for a user").add_argument("github_user_id", type=int)
    sub.add_parser("ci-token", help="issue a new CI upload token for a repository").add_argument("repository")
    args = parser.parse_args()

    with SessionLocal() as db:
        if args.command == "session":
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
