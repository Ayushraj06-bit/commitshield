# CommitShield

Risk-aware secure code integration and CI/CD enforcement. Pull requests are scanned in
GitHub Actions (Semgrep, Gitleaks, OSV-Scanner); a FastAPI backend normalizes and
deduplicates the findings, applies a versioned repository policy with deterministic rules,
and posts **PASS / WARN / BLOCK** back to GitHub as a required Check Run.

| Path | Contents |
|---|---|
| `backend/` | FastAPI API, SQLAlchemy models, Alembic migrations, pytest |
| `frontend/` | React + Vite + TypeScript dashboard |
| `scanners/` | Pinned scanner configs |
| `policies/` | Versioned YAML policies |
| `.github/workflows/` | CI workflows that run the scanners |
| `demo-repo/` | Intentionally vulnerable demo code (fake credentials only) |
| `docs/` | Architecture and setup docs |

## Quick start

Requires Docker Desktop.

```sh
cp .env.example .env          # then set POSTGRES_PASSWORD
docker compose up --build
```

- API: http://localhost:8000/api/health (docs at `/docs`)
- Dashboard: http://localhost:5173

Migrations run automatically on backend start. Seed demo data:

```sh
docker compose exec backend python -m app.seed
```

## API

Interactive docs: http://localhost:8000/docs. A snapshot of the spec is kept in `docs/openapi.json`; regenerate it with:

```sh
docker compose exec -T backend python -c "import json; from app.main import app; print(json.dumps(app.openapi(), indent=2))" > docs/openapi.json
```

- **Dashboard users** sign in with GitHub at `/api/auth/github/login`. New users get the `developer` role; an admin promotes them (`PATCH /api/users/{id}/role`). Roles rank admin > maintainer > reviewer > developer.
- **CI** uploads to `POST /api/scans/results` with `Authorization: Bearer cst_...`, a per-repository token. Only its SHA-256 hash is stored.

Before GitHub OAuth is configured, use the admin CLI (both commands are audited):

```sh
docker compose exec backend python -m app.cli session <github_user_id>   # session JWT for /docs "Authorize"
docker compose exec backend python -m app.cli ci-token owner/repo         # CI upload token, shown once
```

## GitHub enforcement

- PRs in a scanned repo run `.github/workflows/commitshield.yml`: three parallel pinned scanner jobs, then `decide`, which uploads and fails on BLOCK.
- The **CommitShield** GitHub App posts the decision as a check run; branch protection requires it.
- Setup checklist: [docs/github-app-setup.md](docs/github-app-setup.md). Requiring the check: [docs/branch-protection.md](docs/branch-protection.md).

## Tests

```sh
docker compose exec backend pytest
```

Tests create and migrate a separate `<POSTGRES_DB>_test` database, and roll back after each test.

## New migration

```sh
docker compose exec backend alembic revision --autogenerate -m "describe change"
```

Review the generated file before committing. `tests/test_schema.py` fails if models and migrations drift apart.
