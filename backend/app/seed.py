"""Create one admin user and one demo repository. Safe to re-run.

Run: docker compose exec backend python -m app.seed
"""

import os

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db import SessionLocal
from app.models import AuditEvent, Repository, User

DEMO_REPO = "commitshield-demo/demo-repo"
DEMO_REPO_GITHUB_ID = 900000001  # fake until the real demo repo exists


def seed(db: Session) -> None:
    admin_github_id = int(os.environ.get("SEED_ADMIN_GITHUB_ID") or 1000001)
    db.execute(
        insert(User)
        .values(github_user_id=admin_github_id, name=os.environ.get("SEED_ADMIN_NAME") or "demo-admin", role="admin")
        .on_conflict_do_nothing(index_elements=["github_user_id"])
    )
    created = db.execute(
        insert(Repository)
        .values(github_repo_id=DEMO_REPO_GITHUB_ID, full_name=DEMO_REPO, default_branch="main")
        .on_conflict_do_nothing()
        .returning(Repository.id)
    ).scalar()
    if created:
        db.add(AuditEvent(event_type="repository.seeded", object_type="repository", object_id=str(created)))
    db.commit()


if __name__ == "__main__":
    with SessionLocal() as session:
        seed(session)
    print("seed complete")
