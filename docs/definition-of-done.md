# Definition of Done: final check

Each requirement from the project brief and the ten phase specs is listed with its status and evidence.
✅ = done and verified · ⚠️ = done but only partly verified · ❌ = not done.

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| No machine learning; deterministic, explainable rules | ✅ | `backend/app/engine.py` (pure function); `test_engine.py::test_identical_input_gives_identical_output`, `test_input_order_does_not_change_output` |
| Never execute repository code on the API server | ✅ | The API only parses JSON; no `subprocess` in `backend/app` (`test_security.py::test_runner_never_uses_a_shell`); scanners run only in CI or local Docker |
| Redact secrets before logging, storing or displaying (first 4 chars + `****`) | ✅ | `redact.py`, runner masking; `test_security.py::test_secret_never_reaches_logs_db_reports_or_api` |
| Fake credentials only in test/demo data | ✅ | `demo-repo/vulnerable-demo/config.py` (labelled FAKE); test tokens are built at runtime |
| Pin every scanner version and record versions with each scan | ✅ | `run_scanners.py` (digest + SHA-256 + version check); `scans.tool_versions_json`; `test_normalize`/`test_ingest` |
| Least-privilege GitHub permissions; verify webhook HMAC SHA-256 | ✅ | `docs/github-app-setup.md` §3; `permissions: {}` in workflows; repo-scoped tokens; `test_github.py` |
| Missing/failed scanner results on a protected branch = BLOCK (configurable) | ✅ | `fail_open` in policies; `test_engine.py` matrix; `test_reliability.py` |
| Risk score explainable, not an "industry standard" metric | ✅ | The `risk_score` reason shows the arithmetic; wording in the UI, reports and `evaluation.md` |

## Stack

| Required | Status |
|---|---|
| Python 3.12, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16, Pydantic v2, pytest | ✅ |
| React + Vite + TypeScript, Tailwind, Framer Motion, Recharts, React Router, TanStack Query, Lucide | ✅ |
| Docker Compose, GitHub Actions, GitHub App (Checks API) | ✅ |
| Monorepo `/backend /frontend /scanners /policies /.github/workflows /demo-repo /docs` | ✅ |

## Phases

| Phase | "Done when" | Status | Evidence / notes |
|---|---|---|---|
| 1 Foundation | `docker compose up` runs all services; tests pass | ✅ | 4 services (postgres, backend, retention, frontend) |
| 2 Scanners & normalization | Sample outputs become clean normalized findings; tests pass | ✅ | `scanners/samples/`, `test_normalize.py` |
| 3 REST API | Routes, pagination, roles, OAuth → JWT, audit, integration tests, OpenAPI | ✅ | `docs/api.md` (35 operations), `test_api.py`, `test_ingest.py` |
| 4 Policy engine | YAML strict/permissive, evaluation order, decision object, ≥20-case matrix | ✅ | 37 matrix cases |
| 5 GitHub CI/CD | PR from `vulnerable-demo` shows red BLOCK; fixing turns it green | ⚠️ | Verified with the real scanners and API (`scripts/e2e.py`), a simulated CI runner in a Linux container, a fake GitHub API in tests, and actionlint. **Not yet run on real GitHub**: that needs your GitHub App and account (`docs/github-app-setup.md`). |
| 6 Design system & motion | Components, motion list, reduced motion, responsive, accessible | ✅ | Screenshots (desktop, mobile, light); axe-core: 0 WCAG 2.1 A/AA violations on 10 pages × 2 themes |
| 7 Dashboard pages | All 8 pages on the real API with loading/empty/error states | ✅ | Verified in a browser against the live API and in mock mode |
| 8 Audit, reports, exceptions | Audit page, JSON/CSV/PDF, two-approver exceptions, expiry, PR comment, Slack flag | ✅ | `test_workflows.py`; Slack verified with a stubbed webhook only |
| 9 Hardening & evaluation | Security review, reliability tests, e2e, evaluation report, frontend tests | ✅ | `docs/security.md`, `docs/evaluation.md`, 265 backend + 16 frontend tests |
| 10 Delivery | Setup, architecture (Mermaid), API docs, demo script, report outline, DoD | ✅ | This folder; Mermaid diagrams render-checked with mermaid-cli |

## Missing or only partly verified

1. **The live GitHub run (Phase 5's done condition).** It needs: a GitHub App created under your account, the demo repo
   pushed, a tunnel, and a real PR. All code paths are tested against a fake GitHub API and the real scanners, but
   nobody has watched the real check turn red, then green. **Do this before the demo** (`docs/github-app-setup.md`,
   about 15 minutes).
2. **GitHub OAuth sign-in** has only been tested against a mocked GitHub. Test it once with a real OAuth app.
3. **Slack notifications** have only been tested with a stubbed webhook, never against a real Slack workspace.
4. **Fingerprints include line numbers** (as the Phase 2 spec required). If code moves, a finding gets a new
   fingerprint: `first_seen` resets and existing exceptions stop matching. Future work: snippet-hash fingerprints.
5. **Semgrep registry packs** (`p/python`, `p/javascript`) aren't pinned; only the scanner version and our own rules are.
6. **Scale:** rate limits and the GitHub token cache are in-memory per process (single API worker). There is no
   production deployment config (reverse proxy); it is documented in `docs/security.md` but not built.
7. **CI-token trust model:** anyone with write access to a scanned repo can read the token (see the threat model).
   OIDC with a reusable workflow is the planned fix.
8. **The final report itself** isn't written; `docs/report-outline.md` is the outline the team fills in.
9. **Evaluation scope:** the detection numbers come from a tiny, self-made corpus and say nothing about real-world accuracy.
