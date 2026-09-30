# Setup: run CommitShield locally

For a teammate with a fresh clone. Everything runs in Docker Compose; you don't need Python, Node or
PostgreSQL on your machine to run the app.

## 1. Prerequisites

| Tool | Version | Check |
|---|---|---|
| Docker Desktop (or Docker Engine + Compose v2) | 24+ | `docker compose version` |
| Git | any recent | `git --version` |
| Python | 3.11+ *(only for the demo repo builder, scanners and evaluation scripts)* | `python --version` |
| Node.js | 24 *(optional: frontend tests/build outside Docker)* | `node --version` |

Free ports on localhost: **5432** (PostgreSQL), **8000** (API), **5173** (dashboard). Everything binds to
`127.0.0.1` only.

## 2. Clone and configure

```sh
git clone <this-repo-url> commitshield && cd commitshield
cp .env.example .env
```

Edit `.env`:

| Variable | What to put |
|---|---|
| `POSTGRES_PASSWORD` | any URL-safe random string |
| `JWT_SECRET` | `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `SEED_ADMIN_GITHUB_ID` | **your** numeric GitHub id: open `https://api.github.com/users/<your-login>` and copy `id` |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | optional now; needed for "Sign in with GitHub" (step 6) |
| `GITHUB_APP_*`, `GITHUB_WEBHOOK_SECRET` | optional now; needed for PR checks ([github-app-setup.md](github-app-setup.md)) |

On Windows, keep the repo's LF line endings (`.gitattributes` enforces them); don't convert files to CRLF.

## 3. Start everything

```sh
docker compose up -d --build
docker compose ps          # postgres, backend and frontend "(healthy)"; retention "running"
```

- API: <http://localhost:8000/api/health> → `{"status":"ok","database":"ok"}`; docs at <http://localhost:8000/docs>
- Dashboard: <http://localhost:5173>. The first start runs `npm ci` inside the container, which takes about a minute.

Database migrations run automatically when the backend starts.

## 4. Seed demo data

```sh
docker compose exec backend python -m app.seed
```

This creates your admin user (from `SEED_ADMIN_GITHUB_ID`) and the demo repository `commitshield-demo/demo-repo`.

## 5. Look around without GitHub

**Mock data:** open <http://localhost:5173/?mock>. The full UI runs on built-in sample data; exit via the banner.

**Real data without OAuth:**

1. Put a real scan into the database, the same way CI would:
   ```sh
   python scripts/evaluate.py     # builds the demo repo, scans it 3 times, uploads, writes docs/evaluation.md
   ```
2. Sign in with a developer token:
   ```sh
   docker compose exec backend python -m app.cli session <your SEED_ADMIN_GITHUB_ID>
   ```
   On <http://localhost:5173/login>, open **Developer sign-in with a session token** and paste the output.

## 6. Sign in with GitHub (optional)

Create a GitHub OAuth app, or reuse the GitHub App's client ID and secret, with callback
`http://localhost:5173/api/auth/github/callback`. Put the ID and secret in `.env`, then run
`docker compose up -d`. The first login of your GitHub account matches the seeded admin.

## 7. Run the tests

```sh
docker compose exec backend pytest -q                 # backend: API, engine matrix, security, reliability
cd frontend && npm ci && npm test && npm run build    # frontend: Vitest + React Testing Library, type-check
python scripts/e2e.py                                 # end-to-end BLOCK -> fix -> PASS with real scanners
```

CI (`.github/workflows/ci.yml`) runs the same suites on every PR.

## 8. The full GitHub demo

Follow [github-app-setup.md](github-app-setup.md), then [branch-protection.md](branch-protection.md), then
[demo-script.md](demo-script.md).

## Everyday commands

| Task | Command |
|---|---|
| Logs | `docker compose logs -f backend` |
| New migration | `docker compose exec backend alembic revision --autogenerate -m "..."` (review it) |
| Issue a CI token | `docker compose exec backend python -m app.cli ci-token owner/repo` |
| Apply retention now | `docker compose exec backend python -m app.cli purge` |
| Regenerate API docs | `docker compose exec -T backend python -c "import json; from app.main import app; print(json.dumps(app.openapi(), indent=2))" > docs/openapi.json && python scripts/gen_api_docs.py` |
| Reset the database | `docker compose down -v` (**deletes all data**) |

## Troubleshooting

| Symptom | Fix |
|---|---|
| `POSTGRES_PASSWORD ... copy .env.example to .env` | You skipped step 2. |
| Backend restarts with `jwt_secret ... at least 32 characters` or `still the .env.example placeholder` | Generate a real `JWT_SECRET` (step 2) and put it in `.env`. |
| Dashboard shows "Couldn't load this / 401" | Your session expired (8 h). Sign in again. |
| Port already in use | Stop the other service, or change the left side of `ports:` in `docker-compose.yml`. |
| Hot reload doesn't pick up edits on Windows | Polling is already on; save again, or `docker compose restart backend`. |
| `localhost` requests are slow on Windows | Use `127.0.0.1` (IPv6 `localhost` resolution delay). |
