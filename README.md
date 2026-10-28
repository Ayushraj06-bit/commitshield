# CommitShield

Risk-aware secure code integration and CI/CD enforcement. Pull requests are scanned in
GitHub Actions (Semgrep, Gitleaks, OSV-Scanner); a FastAPI backend normalizes and
deduplicates the findings, applies a versioned repository policy with deterministic rules,
and posts **PASS / WARN / BLOCK** back to GitHub as a required Check Run.

| Path | Contents |
|---|---|
| `backend/` | FastAPI API, SQLAlchemy models, Alembic migrations, pytest |
| `frontend/` | React + Vite + TypeScript dashboard |
| `scanners/` | Pinned scanner runner, CI upload script, Semgrep rules, sample outputs |
| `policies/` | Versioned YAML policies |
| `.github/workflows/` | CI workflows that run the scanners |
| `demo-repo/` | Intentionally vulnerable demo code (fake credentials only) |
| `docs/` | Setup, architecture, API, security, evaluation, demo and report docs |
| `scripts/` | End-to-end test, evaluation, API-doc generator, accessibility audit |

## Documentation

| Doc | For |
|---|---|
| [docs/setup.md](docs/setup.md) | Clone and run everything with Docker Compose |
| [docs/architecture.md](docs/architecture.md) | System, PR sequence and ER diagrams (Mermaid); design decisions |
| [docs/api.md](docs/api.md) | API reference generated from the OpenAPI spec |
| [policies/README.md](policies/README.md) | How decisions are made: pipeline and rule precedence |
| [docs/github-app-setup.md](docs/github-app-setup.md) · [docs/branch-protection.md](docs/branch-protection.md) | GitHub App checklist, requiring the check on `main` |
| [docs/security.md](docs/security.md) · [docs/threat-model.md](docs/threat-model.md) | Security review, HTTPS notes, STRIDE, accepted risks |
| [docs/evaluation.md](docs/evaluation.md) | End-to-end results, labelled-corpus scores, timings, limitations |
| [docs/demo-script.md](docs/demo-script.md) | The 7-minute demo |
| [docs/report-outline.md](docs/report-outline.md) · [docs/definition-of-done.md](docs/definition-of-done.md) | Final report outline; DoD check |

## Quick start

Requires Docker Desktop.

```sh
cp .env.example .env          # then set POSTGRES_PASSWORD and JWT_SECRET (docs/setup.md)
docker compose up --build
```
```sh
docker compose ps            #to list all the urls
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
- **CI** uploads to `POST /api/scans/results` with a short-lived **GitHub OIDC** token; only tokens from the repository's `.github/workflows/commitshield.yml` on its default branch are accepted, so a pull request can't forge results. A per-repository `Bearer cst_...` token (only its SHA-256 is stored) remains for local tools; `ALLOW_CI_TOKENS=false` turns it off.

Before GitHub OAuth is configured, use the admin CLI (both commands are audited):

```sh
docker compose exec backend python -m app.cli session <github_user_id>   # session JWT for /docs "Authorize"
docker compose exec backend python -m app.cli ci-token owner/repo         # CI token for local uploads, shown once
```

## GitHub enforcement

- PRs in a scanned repo run `.github/workflows/commitshield.yml`: three parallel pinned scanner jobs, then `decide`, which uploads and fails on BLOCK.
- The **CommitShield** GitHub App posts the decision as a check run; branch protection requires it.
- Setup checklist: [docs/github-app-setup.md](docs/github-app-setup.md). Requiring the check: [docs/branch-protection.md](docs/branch-protection.md).

## Tests

```sh
docker compose exec backend pytest            # backend: unit, integration, security, reliability
cd frontend && npm test                       # frontend: Vitest + React Testing Library
python scripts/e2e.py                         # end-to-end BLOCK -> fix -> PASS with the real scanners
python scripts/evaluate.py                    # regenerate docs/evaluation.md
```

Tests create and migrate a separate `<POSTGRES_DB>_test` database, and roll back after each test.

## New migration

```sh
docker compose exec backend alembic revision --autogenerate -m "describe change"
```

Review the generated file before committing. `tests/test_schema.py` fails if models and migrations drift apart.

## Testing PRs

This section was added to exercise the pull request workflow and can be removed.
