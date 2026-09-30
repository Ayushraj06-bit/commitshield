# CommitShield audit report

Auditor: Claude (code review, QA and DevSecOps audit), started 2026-09-30.
Scope: the whole repository at commit `157d717`, checked against the project brief and the 10 phase specs.
`PROJECT_CONTEXT.md` **does not exist** in the repository; the original brief (from the project chat) is the reference.
Rules followed: one fix per commit (`fix(scope)` / `perf(scope)`), related tests re-run after each fix, nothing
security-relevant weakened, schema changes only through new Alembic migrations, unverifiable items marked
**NOT VERIFIED** with manual steps.

Status: **in progress**. Sections are filled in as the audit proceeds.

## Step 1: Baseline

Measured twice: on the development machine (Windows, Docker Desktop, `docker compose`) and again in a clean Linux
checkout (Python 3.12 venv, `postgres:16-alpine`, Node 22) to confirm nothing depends on the original machine.
Both runs gave the same results.

### Services and database

| Check | Result |
|---|---|
| `docker compose up -d --build` | all 4 services start (postgres, backend, retention, frontend) in about 10 s |
| `GET /api/health` / frontend `/` | 200 / 200 |
| Healthchecks | only `postgres` has one; backend, retention and frontend have none (finding **O1**) |
| Images | `backend` and `retention` are the same 420 MB image built twice (finding **O2**) |
| Migrations on an empty database | `alembic upgrade head` in 1.3 s, `downgrade base` and re-upgrade clean, head `0007` |
| Seed | `python -m app.seed` twice: idempotent (1 user, 1 repository) |
| Schema | 10 tables; every foreign key and the hot-path columns are indexed, except `audit_events`, which has no secondary index although the audit page filters and sorts it (finding **P1**) |

### Backend

| Check | Result |
|---|---|
| `pytest` | **286 passed** in 8 s |
| Coverage (`pytest-cov`) | **95 %** of 2,230 statements; lowest: `app/cli.py` 0 %, `routes/auth.py` 74 %, `notify.py` 83 % |
| `ruff check` (ruff 0.16.9 defaults) | 32 findings, all style: 20 import order, 3 unused `noqa`, 3 implicit string concatenation, 3 `dict()` calls, 3 others. On Windows it also reports 59 `EXE002` because the bind mount marks every file executable; that is an artefact of the machine, not the code |
| `ruff` with bugbear/bandit/pylint rules | 21 findings, reviewed by hand: `S310` (urllib with a configurable URL, intended), `PLC0415` (deliberate local imports), no real defect |
| `mypy app` | 32 errors in 15 files. Nearly all are `str` passed where a `Literal` is declared, and `Optional` values that the control flow already guarantees. The three that looked real (`github.py:54`, `ingest.py:110`, `routes/auth.py:87`) were traced and are guarded before use. No type checker runs in CI (finding **T1**) |
| Adapters against the recorded scanner samples | baseline 0/0/0 findings, vulnerable demo 3 Semgrep + 1 Gitleaks + 5 OSV; output is deterministic (same fingerprints on a second run) and original severities are kept |
| Policy matrix tests | 45 engine tests pass, 37 of them the policy matrix |

API latency (30 authenticated requests each, local, 12 scans / 54 findings / 32 audit events in the database):

| Endpoint | p50 | p95 |
|---|---|---|
| `GET /api/scans/{id}/findings` | 8.6 ms | 9.3 ms |
| `GET /api/dashboard/summary` | 14.6 ms | 16.3 ms |
| `GET /api/scans/{id}` | 7.8 ms | 9.1 ms |

### Frontend

| Check | Result |
|---|---|
| Linter | none configured (no ESLint config, no `lint` script) (finding **T2**) |
| `tsc --noEmit` | 0 errors |
| `vitest run` | **16 passed** |
| `npm run build` | 1 s. Entry chunk 329 kB (104 kB gzip), `Overview` 381 kB (110 kB gzip, mostly Recharts), `ui` 156 kB (51 kB gzip), CSS 42 kB (11 kB gzip), 12 font files 303 kB. The mock-data module is imported statically by the API client, so it ships in the production entry chunk (finding **P2**) |

### CI (GitHub Actions)

Run 1 of `CI` on `main` (commit `157d717`, the only run so far): **success in 48 s** wall time. The three jobs
already run in parallel: `backend` 44 s (cold pip install 11 s, pytest 9 s), `frontend` 20 s (npm ci 6 s, tests 2 s,
build 2 s), `workflows` (actionlint) 15 s. The CommitShield scan workflow itself (`demo-repo/.../commitshield.yml`)
has never run on GitHub: that needs the demo repository and the GitHub App (**NOT VERIFIED**, see the manual steps).

### Compose in the audit sandbox

The sandbox reaches the internet only through an HTTPS proxy, so the backend image was built from the unchanged
`backend/Dockerfile` with the proxy CA passed as a BuildKit secret (secrets leave nothing in the image), and the
frontend container used the host network so `npm ci` could reach the registry. Result: `postgres` healthy,
`backend`, `retention` and `frontend` up, `/api/health` 200, frontend 200, frontend-to-API proxy 200.
Backend image **445 MB** (100 MB compressed) built in 31 s.

### End to end (real scanners)

`scripts/e2e.py` with the pinned Semgrep, Gitleaks and OSV-Scanner images: main **PASS**, vulnerable PR **BLOCK**
(secret), fixed PR **PASS**, about 6 s per scan; 6 of 6 planted issues found, 0 false positives. The corpus is small
and ours, so this says nothing about real-world accuracy.

## Issues log (running)

Severity: **C** critical, **H** high, **M** medium, **L** low. Status: ✅ fixed (commit), 📋 listed for a decision,
⏳ open.

| ID | Sev | Phase | File | Problem | Fix | Status |
|---|---|---|---|---|---|---|
| S1 | C | 2/5 | `scanners/run_scanners.py` | Semgrep ran with `--exclude=.commitshield --exclude=.github`, which match a directory of that name **at any depth** of the PR checkout. A PR could put `eval()` in `src/.commitshield/x.js`, `require()` it, and Semgrep never saw it. Reproduced: 3 planted findings hidden | Exclusions removed; clean demo `main` (with its vendored tooling) still has 0 findings | ✅ `fc78b50` |
| S2 | C | 2/5 | `scanners/run_scanners.py` | In git mode (`--git-range`, what CI runs) Gitleaks also loads `<checkout>/.gitleaksignore`; no flag disables it. A PR adding a `.gitleaksignore` with its own leak fingerprint got **0 findings** with the pinned 8.30.1 binary | Gitleaks scans `<checkout>/.git` (same history, a directory PR content can't write to); regression test runs the real binary | ✅ `499a030` |
| B1 | M | 8 | `backend/app/routes/exceptions.py` | The engine matches exceptions by fingerprint **or** tracking key, but finding detail looked them up by fingerprint only: after code moved, the drawer showed no exception for a waived finding | `latest_for` matches the same way as the engine | ✅ `db1b305` |
| B2 | M | 5 | `backend/app/github.py` | A missing or non-PEM `GITHUB_APP_PRIVATE_KEY_PATH` raised `FileNotFoundError`/`ValueError` past `publish_decision`, so an already-stored upload returned 500 | Key errors become `GitHubError`; upload returns 201 with `check_run: failed` | ✅ `0418756` |
| T3 | L | 1 | `backend/tests/test_redact.py` | The redaction filter was only unit-tested, not through `setup_logging()` with uvicorn's loggers | End-to-end test, mutation-checked (fails without the filter) | ✅ `269a492` |
| T4 | L | 3 | `backend/tests/test_contracts.py` | No test proved *every* list endpoint paginates and *every* write is audited | Route-inventory tests from the OpenAPI spec, mutation-checked | ✅ `a0c7c65` |
| S3 | C | 5 | `demo-repo/app/.github/workflows/commitshield.yml`, `scanners/semgrep-pin.txt` | Only `semgrep==1.177.0` was pinned; its ~65 transitive dependencies resolved to the newest release on every CI run, unhashed, inside the `pull_request_target` job whose output gates the merge | Full uv-compiled lock with hashes, installed with `pip --require-hashes`; verified on glibc 2.39 / Python 3.12, same findings as the Docker image | ✅ `3b47ca6` |
| S4 | H | 1 | `backend/app/config.py` | The `.env.example` `JWT_SECRET` placeholder is 45 chars, so `min_length=32` accepted it: a token forged with the public placeholder got **200 on admin-only `GET /api/users`**; the demo exposes the API through a public tunnel | Startup refuses the placeholder | ✅ `db07bb1` |
| S5 | M | 1 | `backend/app/config.py` | A setting that failed validation (e.g. a too-short real `JWT_SECRET`) was echoed as `input_value='...'` in the startup traceback | `hide_input_in_errors=True` | ✅ `45b3c9a` |
| B3 | M | 5 | `scanners/run_scanners.py` | `semgrep --version` phones home to semgrep.dev; offline it hung 60 s and the uncaught `TimeoutExpired` crashed the runner before `manifest.json` was written | `--disable-version-check` (1.4 s offline); timeout → scanner "failed" (fail closed) | ✅ `e4c4f0d` |
| B4 | L | 5 | `backend/tests/test_security.py` | My S2 fix broke `test_runner_accepts_sha_and_ref_ranges` (fake `/r` path) and made the reject test pass for the wrong reason; caught by the full-suite run | Tests use a real `.git` dir and match the range error | ✅ `c9f8f8b` |
| U1 | M | 6 | `frontend/src/pages/*.tsx` | Page scrolled sideways: Overview and Settings **274 px** at 360 px wide and 122 px at 768 px; Scan detail 10 px (grid items default to `min-width:auto`, so a 36rem table widened its column) | `*:min-w-0` on grid containers; tables scroll inside their card | ✅ `44410aa` |
| U2 | M | 6 | `frontend/src/components/DataTable.tsx` | axe **serious** `scrollable-region-focusable` on Settings with live data (the old 0-violation result was measured on mock data only) | Scroll region focusable and labelled | ✅ `44410aa` |
| D1 | M | 10 | `docs/github-app-setup.md`, `architecture.md`, `threat-model.md`, `README.md`, `api.md`, … | Docs still described `cst_` tokens after the OIDC switch: told users to create a `COMMITSHIELD_TOKEN` secret the workflow never reads, said fork PRs stay blocked (they work), both diagrams showed `Bearer cst_`; ER diagram lacked `track_key` and `rate_limit_windows`; `openapi.json` stale | Rewritten and regenerated; 3 Mermaid diagrams render with mermaid-cli | ✅ `d9f134e` |
| E1 | L | 3 | `backend/app/main.py` | Every error was `{"detail": ...}` JSON except an unhandled exception (Starlette `text/plain` 500) | Catch-all handler: JSON, logged redacted, message not echoed | ✅ `c4b6be9` |
| Q1 | L | 4 | `backend/app/engine.py` | `PRECEDENCE` was an unused constant only the docstring cited; the real order came from `FINDING_RULES` | Derived from `FINDING_RULES`; test checks reasons follow it | ✅ `d987a7a` |
| P3 | M | 5 | `scanners/semgrep-pin.txt` | Semgrep 1.177.0 (and the latest, 1.178.0) requires `pyjwt~=2.13.0`, which has 9 CVEs fixed in 2.14.0 (pre-existing; the lock made it visible). `pyjwt` is only used by Semgrep's MCP server, not by `semgrep scan` | Needs your decision (see manual items) | 📋 |
| S6 | L | 8 | `backend/app/normalize/gitleaks.py` | Secrets are masked on the runner, so a secret's fingerprint/track key can't include its value: an approved exception for one secret also covers a *different* secret later committed at the same place. Only matters under policies that allow waiving secrets (not `strict`) | Needs a design decision (a keyed hash of the secret on the runner) | 📋 |
