"""Tests run against a throwaway `<db>_test` database built by the real Alembic migrations.
Each test runs inside a transaction that is rolled back afterwards."""

import itertools
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.orm import Session

from app.auth import issue_session, new_ci_token
from app.config import settings
from app.db import get_db
from app.main import app
from app.models import Repository, User

_url = make_url(settings.database_url)
TEST_URL = _url.set(database=f"{_url.database}_test")


@pytest.fixture(scope="session")
def engine():
    admin = create_engine(_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{TEST_URL.database}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{TEST_URL.database}"'))
    admin.dispose()

    cfg = Config("alembic.ini")
    cfg.attributes["url"] = TEST_URL
    command.upgrade(cfg, "head")

    eng = create_engine(TEST_URL)
    yield eng
    eng.dispose()


@pytest.fixture
def db(engine):
    with engine.connect() as conn:
        outer = conn.begin()
        # Code under test may commit; that only releases a savepoint inside `outer`.
        with Session(conn, join_transaction_mode="create_savepoint") as session:
            yield session
        outer.rollback()


@pytest.fixture(autouse=True)
def fresh_dashboard_cache():
    from app.routes import dashboard

    dashboard._cache.update(key=None, at=0.0, value=None)  # each test's rolled-back data must not leak via the cache
    yield


@pytest.fixture(autouse=True)
def fresh_rate_limits():
    from app.security import MemoryStore, limiter

    limiter.store = MemoryStore()  # each test: empty windows, and no writes to the dev database
    yield


@pytest.fixture
def client(db):
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


# --- API fixtures -------------------------------------------------------------

SAMPLES = Path(__file__).resolve().parents[2] / "scanners" / "samples"
TOOLS = ("semgrep", "gitleaks", "osv-scanner")
REPO = "acme/demo"


def auth_headers(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {issue_session(user.id)}"}


@pytest.fixture
def make_user(db):
    ids = itertools.count(50_000)

    def make(role: str = "developer") -> User:
        user = User(github_user_id=next(ids), name=f"{role}-user", role=role)
        db.add(user)
        db.flush()
        return user

    return make


@pytest.fixture
def ci(db):
    """A registered repository and the headers CI would send for it."""
    repo = Repository(github_repo_id=424242, full_name=REPO)
    token, repo.ci_token_hash = new_ci_token()
    db.add(repo)
    db.flush()
    return SimpleNamespace(repo=repo, token=token, headers={"Authorization": f"Bearer {token}"})


@pytest.fixture
def upload_payload():
    """Build a CI upload from the real scanner samples (variant: vulnerable-demo | baseline)."""

    def build(variant: str = "vulnerable-demo", **overrides) -> dict:
        body = {
            "repository": REPO,
            "commit_sha": "a" * 40,
            "scan_type": "pull_request",
            "branch": "vulnerable-demo",
            "base_branch": "main",
            "pr_number": 1,
            "manifest": json.loads((SAMPLES / variant / "manifest.json").read_text()),
            "results": {t: json.loads((SAMPLES / variant / f"{t}.json").read_text()) for t in TOOLS},
        }
        return body | overrides

    return build
