# CommitShield audit report

**Auditor:** Claude (code review, QA and DevSecOps audit), 2026-09-29/30.
**Scope:** the whole repository at `157d717` (the last commit before the audit), checked against the project brief
and the 10 phase specs. `PROJECT_CONTEXT.md` **does not exist** in the repository, so the reference is the brief from
the project chat and `docs/definition-of-done.md`.
**Result:** 24 `fix`/`perf` commits and 2 test-only commits on `claude/adoring-lamport-ihol1k` (plus this report's own), one fix
per commit, related tests re-run after each. Nothing security-relevant was weakened; the one schema change is
migration `0008`; no route was renamed or removed.

**Where it ran.** A clean Linux checkout (Python 3.12, PostgreSQL 16, Node 22, Docker, Chromium), plus the
baseline from the Windows development machine. The sandbox reaches the internet only through an allow-listing
proxy: `ghcr.io` image blobs, `api.osv.dev`, `api.deps.dev` and `semgrep.dev` are blocked. Gitleaks and
OSV-Scanner therefore ran as their pinned, SHA-256-verified release binaries (the path CI uses), and OSV-Scanner could
not query its database. Everything that depended on those, or on your GitHub App, is marked **NOT VERIFIED** with
steps in [section 5](#5-items-that-need-your-decision-or-manual-setup).

## Headline findings

1. **Three ways a pull request could get past the merge gate (Critical, all fixed).**
   - **S1:** Semgrep skipped any directory named `.commitshield` or `.github` at any depth, so code placed in
     `src/.commitshield/x.js` and `require()`d from the app was never scanned.
   - **S2:** in the git-range mode CI uses, Gitleaks loads the PR's own `.gitleaksignore`, so a PR could list its
     own leak and pass with **0 findings**.
   - **S3:** Semgrep's ~65 dependencies were unpinned and unhashed inside the `pull_request_target` job that gates
     the merge.

   All three were reproduced with the real, pinned scanners before being fixed.
2. **Remote admin takeover with the example config (High, fixed).** The `.env.example` JWT secret passed validation;
   a token forged with it got HTTP 200 on the admin-only `GET /api/users`, and the demo exposes the API through a
   public tunnel. The API now refuses to start with it.
3. **The docs contradicted the code (Medium, fixed).** The OIDC switch in `157d717` never reached the docs: the setup
   guide told users to create a secret the workflow never reads, and the diagrams, threat model and API docs still
   showed the old CI tokens.
4. **Mobile layout and accessibility regressions (Medium, fixed).** At 360 px and 768 px the Overview and Settings
   pages scrolled sideways (by up to 274 px), and axe found a serious violation that only shows with live data.
   After the fix, a browser run of 140 page loads (live + mock, three widths, both themes) is clean.
5. **Performance:**
   - dashboard summary **93 → 5 ms** p50 at 150k findings;
   - audit-log object filter **39 → 7 ms**;
   - production entry bundle **−7 kB gzip**;
   - backend image **445 → 399 MB**.

## 1. Scorecard per phase

Items are the checklist items from the audit brief. ✅ = 1, ⚠️ = ½, ❌ = 0. "Before" is `157d717`, "after" is this branch.
The evidence for every item is in [Appendix B](#appendix-b-phase-by-phase-verification-step-2).

| Phase | Items | Before | After | What is still open |
|---|---|---|---|---|
| 1 Foundation | 5 | 80 % (example JWT secret accepted; redaction untested through real logging) | **100 %** | – |
| 2 Scanners | 9 | 83 % (S1/S2: scanners could be evaded; S3: Semgrep deps unpinned) | **100 %** | OSV live query NOT VERIFIED in the sandbox |
| 3 API | 6 | 83 % (3 of 6 lists had no filters; OAuth only mocked) | **92 %** | OAuth only against a mocked GitHub (⚠️) |
| 4 Policy engine | 8 | 100 % | **100 %** | – |
| 5 GitHub | 9 | 89 % (a bad App key failed uploads; CI logs code-level only) | **94 %** | No secrets in CI logs: code-level only (⚠️); **live GitHub run NOT VERIFIED** |
| 6 UI & motion | 7 | 79 % (horizontal scroll at 360/768 px; axe serious on live Settings) | **100 %** | – |
| 7 Pages | 5 | 100 % | **100 %** | – |
| 8 Audit, reports, exceptions | 6 | 92 % (a moved finding's exception wasn't shown) | **100 %** | S6 is a design decision |
| 9 Hardening | 6 | 100 % (e2e verified on Windows at `157d717`) | **92 %** | The runner changed; full `scripts/e2e.py` with live OSV not re-run here (⚠️, 5.2) |
| 10 Delivery | 4 | 50 % (setup placeholder bug, stale diagrams/docs, stale DoD) | **88 %** | Demo script reviewed, not rehearsed on GitHub (⚠️) |
| **Overall** | **65** | **87 %** | **97 %** | |

Rows in *italics* in Appendix B were added by the audit because "actually works" covers them (the PR can't evade
the scanners; publishing never fails an upload; the drawer shows the exception that applies).

## 2. Issues

Severity **C** critical · **H** high · **M** medium · **L** low. Status ✅ fixed (commit) · 📋 needs your decision ·
💡 recommendation, not done · ↩ tried and rejected.

| ID | Sev | Phase | File | Problem | Fix | Status |
|---|---|---|---|---|---|---|
| S1 | C | 2, 5 | `scanners/run_scanners.py` | `--exclude=.commitshield --exclude=.github` matched those names **at any depth** of the PR checkout. Reproduced: `.commitshield/evil.js`, `lib/.commitshield/deep.js`, `src/.github/hidden.py` were all unscanned | No exclusions; the clean demo `main` (with its vendored tooling) still has 0 findings | ✅ `fc78b50` |
| S2 | C | 2, 5 | `scanners/run_scanners.py` | Gitleaks git mode also loads `<checkout>/.gitleaksignore` (no flag disables it). A PR adding one with its own fingerprint got **0 leaks** from the pinned 8.30.1 binary | Gitleaks reads `<checkout>/.git` (same history; PR content can't write there); regression test runs the real binary | ✅ `499a030` |
| S3 | C | 5 | `scanners/semgrep-pin.txt`, `commitshield.yml` | Only `semgrep==1.177.0` pinned; ~65 transitive deps resolved fresh and unhashed on each run in the job that gates the merge | uv-compiled lock of all 66 packages with hashes, `pip --require-hashes`; verified on glibc 2.39/Py 3.12, same findings as the Docker image | ✅ `3b47ca6` |
| S4 | H | 1 | `backend/app/config.py` | The 45-char `.env.example` JWT placeholder passed `min_length=32`; a token forged with it got **200 on `GET /api/users` (admin)** | Startup refuses the placeholder | ✅ `db07bb1` |
| S5 | M | 1 | `backend/app/config.py` | A setting failing validation (e.g. a too-short real `JWT_SECRET`) was printed as `input_value='…'` in the startup traceback | `hide_input_in_errors=True` | ✅ `45b3c9a` |
| B1 | M | 8 | `backend/app/routes/exceptions.py` | Engine matches exceptions by fingerprint **or** tracking key; finding detail used the fingerprint only, so moved findings showed "no exception" while waived | Same matching as the engine | ✅ `db1b305` |
| B2 | M | 5 | `backend/app/github.py` | Missing or non-PEM App key raised past `publish_decision`: an already-stored upload returned **500** | Key errors become `GitHubError`: upload 201, `check_run: failed`; webhooks stay retryable (502) | ✅ `0418756` |
| B3 | M | 5 | `scanners/run_scanners.py` | `semgrep --version` phones home; offline it hung 60 s and the uncaught `TimeoutExpired` crashed the runner before `manifest.json` | `--disable-version-check` (1.4 s offline); timeout = scanner failed (fail closed) | ✅ `e4c4f0d` |
| A1 | M | 3 | `backend/app/routes/repositories.py`, `users.py` | 3 of 6 list endpoints had no filters | `?q=` on repositories; `?scan_type=&outcome=&pr_number=&branch=` on scan history; `?role=` on users | ✅ `52c9e39` |
| U1 | M | 6 | `frontend/src/pages/*.tsx` | Page scrolled sideways: Overview/Settings **274 px** at 360 px, 122 px at 768 px; Scan detail 10 px (grid items keep `min-width:auto`, so a 36 rem table widened the column) | `*:min-w-0` on grid containers | ✅ `44410aa` |
| U2 | M | 6 | `frontend/src/components/DataTable.tsx` | axe **serious** `scrollable-region-focusable` on Settings with live data (earlier 0-violation claim was on mock data) | Scroll region focusable and labelled | ✅ `44410aa` |
| D1 | M | 10 | `docs/*`, `README.md` | After the OIDC switch the docs still required a `COMMITSHIELD_TOKEN` secret the workflow never reads, said fork PRs stay blocked (they work), showed `Bearer cst_` in both diagrams; ER diagram lacked `track_key`/`rate_limit_windows`; `openapi.json` stale | Rewritten and regenerated; all 3 Mermaid diagrams render (mermaid-cli) | ✅ `d9f134e` |
| D2 | L | 10 | `docs/definition-of-done.md` | Items 4–7 described limitations already fixed; stale counts | Updated | ✅ `56473fe` |
| P1 | M | 3, 8 | `backend/app/models.py` (migration `0008`) | `audit_events` had no secondary index: each filtered page = seq scan + count of 200k rows | Indexes (object_type, object_id), actor_id, event_type `text_pattern_ops` | ✅ `828c586` |
| P4 | M | 7 | `backend/app/routes/dashboard.py` | Summary 93 ms p50 at scale; the trend seq-scanned every finding | Trend from stored per-scan counts (identical JSON); shared cache keyed on newest scan/repo id | ✅ `e8c4692`, `4b4658b` |
| P2 | L | 6 | `frontend/src/lib/api.ts` | Mock dataset shipped in the production entry chunk | Dynamic import in mock mode only | ✅ `b48c9d4` |
| O2 | L | 1 | `backend/Dockerfile`, `docker-compose.yml` | Production image carried pytest/httpx2, tests and local caches; the same image built twice | Multi-stage (`runtime` default, `dev` for Compose), built once; `requirements-dev.txt` | ✅ `5d22c95` |
| O1 | L | 1 | `docker-compose.yml` | Only postgres had a healthcheck; retention guessed with `sleep 60` | Backend/frontend healthchecks; retention waits for a healthy backend | ✅ `9018e2b` |
| E1 | L | 3 | `backend/app/main.py` | Unhandled exceptions returned Starlette's `text/plain` 500, unlike every other error | Catch-all `{"detail": …}` handler, logged redacted, message not echoed | ✅ `c4b6be9` |
| Q1 | L | 4 | `backend/app/engine.py` | `PRECEDENCE` was an unused constant only the docstring cited | Derived from the order the engine uses; test | ✅ `d987a7a` |
| T3 | L | 1 | `backend/tests/test_redact.py` | Redaction filter only unit-tested | End-to-end through `setup_logging()` and uvicorn's loggers (mutation-checked) | ✅ `269a492` |
| T4 | L | 3 | `backend/tests/test_contracts.py` | No proof that every list paginates and every write is audited | Route-inventory tests from OpenAPI (mutation-checked) | ✅ `a0c7c65` |
| T5 | L | – | `backend/tests/*` | My own fixes broke 2 tests along the way (fake `/r` path after S2; `.env.example` not mounted in the container); new tests added 4 ruff findings | Fixed; ruff back to baseline | ✅ `c9f8f8b`, `09897fb`, `cf1aacf` |
| P3 | M | 5 | `scanners/semgrep-pin.txt` | Semgrep 1.177.0 (and the latest, 1.178.0) requires `pyjwt~=2.13.0`: 9 CVEs fixed in 2.14.0. Pre-existing; the lock made it visible. Only Semgrep's MCP server uses pyjwt, not `semgrep scan` | See 5.4 | 📋 |
| S6 | L | 8 | `backend/app/normalize/gitleaks.py` | Secrets are masked on the runner, so an exception for one secret also covers a *different* secret later committed at the same place. `strict` can't waive secrets, so only relaxed policies are affected | See 5.5 | 📋 |
| S7 | L | 9 | `docs/github-app-setup.md` | Behind the tunnel all clients share the tunnel's IP, so rate limits become global unless `TRUST_PROXY_HEADERS=true` | See 5.6 | 📋 |
| T1 | L | 3 | CI | No linter/type checker in CI: ruff 32 style findings, mypy 31 (mostly `str` vs `Literal`) | Pin ruff + a config, add a CI step; then burn down mypy | 💡 |
| T2 | L | 6 | `frontend/` | No ESLint | Add `eslint` + `typescript-eslint` + `react-hooks` | 💡 |
| C1 | L | 3 | `frontend/src/lib/types.ts` | Types are hand-written; all 20 interfaces currently match the OpenAPI schemas (checked field by field) but can drift | Generate them with `openapi-typescript docs/openapi.json` | 💡 |
| X1 | – | 6 | `frontend/vite.config.ts` | Preloading the Inter font | Fonts ready before first text on `/login`, but the heading appeared ~240 ms **later** on slow 4G on both pages (font competes with JS) | ↩ reverted |
| X2 | – | 3 | ingest | Changing the insert batch size (250/1000/5000) | Within noise (1.38–1.67 s for 3,000 findings); inserts are already batched (3 statements) | ↩ no change |
| X3 | – | 1 | Docker | Dropping precompiled `.pyc` (31 MB) | Would recompile on every start (`PYTHONDONTWRITEBYTECODE=1`) | ↩ no change |

## 3. Before and after

| Metric | Before (`157d717`) | After (this branch) |
|---|---|---|
| Backend tests | 286 passed | **302 passed** (301 + 1 skipped when the Gitleaks binary isn't on PATH) |
| Backend coverage | 95 % of 2,230 statements | 95 % of 2,271 statements |
| Frontend tests / `tsc` | 16 passed / 0 errors | 16 passed / 0 errors |
| ruff / mypy | 32 / 32 errors | 32 / 31 errors |
| Scanner evasion (planted) | 3 Semgrep findings hidden; 1 secret hidden by `.gitleaksignore` | **0 hidden** |
| Semgrep install | 1 pinned package, 65 floating, no hashes | 66 pinned, all hash-checked |
| Entry JS chunk | 328.9 kB (104.4 kB gzip) | **307.3 kB (97.3 kB gzip)**; mock data is its own 6.8 kB-gzip chunk |
| Total JS | 932,056 B | 932,187 B (unchanged; code moved, not added) |
| Backend image | 445 MB (99.9 MB compressed), pytest inside, `/app` 22 MB | **399 MB (92.3 MB)**, no test tools, `/app` 732 KB |
| Compose health | 1 of 4 services with a healthcheck | postgres, backend, frontend report **healthy**; retention starts after the backend is healthy |
| Fresh migration | 1.3 s (Windows), head `0007` | 0.9 s (Linux), head `0008`; downgrade/upgrade clean |
| UI (140 page loads: live + mock × 360/768/1440 × dark/light) | 22 with problems (overflow, 1 axe serious) | **0** |
| CI duration (GitHub Actions) | 48 s (run 1: backend 44 s, frontend 20 s, workflows 15 s, in parallel) | **NOT VERIFIED**: CI runs when this branch is opened as a PR |

API latency at scale (20 repositories, 6,000 scans, 150,000 findings, 200,000 audit events; one uvicorn worker, 40
requests after 5 warm-ups). The small-database baseline (12 scans) is in Appendix A.

| Endpoint | p50 before | p50 after | p95 before | p95 after |
|---|---|---|---|---|
| `GET /api/dashboard/summary` | 93.0 ms | **5.1 ms** | 101.8 ms | **5.7 ms** |
| `GET /api/audit-events?object_type=…&object_id=…` | 38.6 ms | **6.7 ms** | 43.6 ms | **10.0 ms** |
| `GET /api/audit-events?event_type=exception.` | 23.7 ms | 21.5 ms | 24.4 ms | 22.6 ms |
| `GET /api/scans/{id}/findings?page_size=50` | 7.9 ms | 9.0 ms | 9.2 ms | 10.8 ms |
| `GET /api/scans/{id}` | 6.8 ms | 7.1 ms | 7.4 ms | 8.6 ms |
| `GET /api/repositories` | 13.0 ms | 13.3 ms | 14.2 ms | 13.8 ms |
| `GET /api/audit-events` (unfiltered) | 17.3 ms | 18.1 ms | 23.6 ms | 24.7 ms |

Differences of ±1–2 ms are noise (between the two runs the ingest profiling also added ~20 large scans). The two
big wins were confirmed with same-data A/B runs: summary 91.5 → 61.5 ms (trend query) → 5.1 ms (cache); audit object
filter 39.9 → 7.7 ms (index). The summary JSON is byte-for-byte identical before and after.

## 4. Definition of Done

| Requirement | Status | Evidence |
|---|---|---|
| Deterministic, explainable rules; no ML | ✅ | `engine.py` pure function; `test_identical_input_gives_identical_output`, `test_reasons_follow_the_documented_precedence` |
| Never execute repository code | ✅ | API parses JSON only; scanners only read; `test_runner_never_uses_a_shell` |
| Redact secrets before logging, storing, displaying | ✅ | Runner masking; adapters; log filter (end-to-end test); reports; drawer (walk-through: raw token absent from API) |
| Fake credentials only | ✅ | Dogfood Gitleaks over the whole history: 3 hits, all labelled fixtures (FAKE demo token in the raw sample, a 16-char test string) |
| Pin every scanner, record versions per scan | ✅ | Digests, release SHA-256, hash-locked Semgrep, rule hashes in `tool_versions_json` |
| Least-privilege GitHub; webhook HMAC | ✅ | `permissions: {}` + per job; `hmac.compare_digest`; repo-scoped tokens |
| Missing/failed scanner on protected branch = BLOCK | ✅ | Engine matrix; runner timeouts/crashes now also become "failed" |
| Explainable risk score | ✅ | `risk_score` reason shows the arithmetic |
| Phase 5 done condition: red check → fix → green on real GitHub | ⚠️ **NOT VERIFIED** | Same flow verified locally (Appendix E); needs your App (5.1) |
| GitHub OAuth, Slack against the real services | ⚠️ **NOT VERIFIED** | Tested against fakes only (5.3) |
| The written report | ❌ | `docs/report-outline.md` is the outline |

## 5. Items that need your decision or manual setup

### 5.1 The live GitHub run (Phase 5's done condition): NOT VERIFIED

1. On your machine: `git pull`, then `docker compose up -d --build`. This builds the new `dev` image and applies
   migration `0008`. Check that `docker compose ps` shows postgres, backend and frontend as `(healthy)`.
2. Make sure `.env` has a real `JWT_SECRET`; the API now refuses the placeholder.
3. Rebuild the demo repo, because the vendored tooling changed (runner, hash-locked Semgrep):
   `python demo-repo/build_demo_repo.py ../commitshield-demo`, then push `main` and `vulnerable-demo` to a new GitHub repo.
4. Follow `docs/github-app-setup.md`:
   - App permissions: Checks write, Pull requests write, Metadata read.
   - Install the App on the demo repo.
   - Set the repository **variable** `COMMITSHIELD_API_URL` to the tunnel URL. **No secret is needed** (OIDC).
   - Put your handle in the demo repo's `.github/CODEOWNERS`.
5. Open the PR `vulnerable-demo → main`. Expect the check to go *queued*, then **failure** with "BLOCK (decided by secret)".
6. Run `python demo-repo/build_demo_repo.py --fix ../commitshield-demo && cd ../commitshield-demo && git push --force-with-lease`.
   Expect a new queued check, then **success**, and the PR comment edited to "resolved".
7. Require the check in a branch ruleset (`docs/branch-protection.md`).

### 5.2 Re-run the real end-to-end test with live OSV: NOT VERIFIED here

`python scripts/e2e.py` with the stack up. Expected: main PASS, vulnerable-demo BLOCK (secret), fixed PASS.
In this sandbox the same flow passed with real Semgrep and Gitleaks, but OSV output was replayed from
`scanners/samples/` (Appendix E).

### 5.3 CI duration after the audit, OAuth and Slack: NOT VERIFIED

- **CI:** open a PR from `claude/adoring-lamport-ihol1k` and note the `CI` run time. The backend job now installs
  `requirements-dev.txt`; this was simulated in a fresh venv (302 passed).
- **OAuth:** create an OAuth app with callback `http://localhost:5173/api/auth/github/callback`, set
  `GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET`, sign in once, and check that your account matches the seeded admin.
- **Slack:** set `SLACK_NOTIFICATIONS=true` and `SLACK_WEBHOOK_URL` to a test channel, then upload a BLOCK scan.

### 5.4 Decision: Semgrep's `pyjwt` pin (P3)

Options:
- **(a)** Keep it. `semgrep scan` never imports pyjwt; only Semgrep's MCP server does.
- **(b)** Force `pyjwt>=2.14` with `uv pip compile --override`, against Semgrep's declared constraint. That combination is untested.
- **(c)** Run Semgrep in CI from the pinned Docker image instead of pip.

Recommendation: **(a)** now, and regenerate the lock when Semgrep relaxes the pin (the regeneration command is at
the top of `semgrep-pin.txt`).

### 5.5 Decision: exceptions for secrets (S6)

With `strict` (the default), secrets can't be waived, so nothing changes.

If you let a policy waive secrets, the runner should add a hash of the secret to each leak so an exception can't
cover a different secret. The hash would be keyed per repository, because a plain hash of a weak password can be
brute-forced. That needs a key on the runner, so it's a design change; tell me if you want it.

### 5.6 Configuration you should set

- **Behind the tunnel:** `TRUST_PROXY_HEADERS=true`. Otherwise every client shares the tunnel's IP and one rate-limit
  budget: 20 sign-in requests per minute for everyone. Only do this when the tunnel is the way in.
- **Production:** `ALLOW_CI_TOKENS=false` once OIDC uploads work, and a branch ruleset plus CODEOWNERS on `main`.
  Whoever can change `main` can change the scan workflow.

## 6. Remaining limitations

- **Real GitHub, live OSV, OAuth, Slack and post-audit CI timing are NOT VERIFIED** (section 5).
- **Finding identity:** tracking keys survive code moving, not edits to the flagged line itself. For secrets, see S6.
- **Stateless sessions:** a JWT stays valid until it expires (8 h) after logout.
- **Scale:** rate limits are per client IP (shared in PostgreSQL); the GitHub token cache is per process.
- **Scanner binaries restored from the Actions cache are not re-hashed on use.** The cache is written only in the
  default branch's scope, so poisoning it needs write access to `main`.
- **The evaluation corpus is tiny and self-made:** detection numbers say nothing about real-world accuracy.
- **Not measured here:** 60 fps. Every animation touches only `transform`/`opacity` (measured), so there is no
  layout thrash, but frame timing on real devices was not measured.
- **Not needed:** virtualizing or memoizing the findings table. It is server-paginated at 25 rows, so there was
  nothing to gain.

---

## Appendix A: Step 1 baseline (before, `157d717`)

Measured on the Windows development machine (Docker Desktop) and again in the clean Linux sandbox; both agree.

| Check | Result |
|---|---|
| `docker compose up -d --build` | 4 services up in ~10 s; `/api/health` 200, frontend 200; only postgres had a healthcheck; backend and retention built as two 420 MB images |
| Migrations on an empty database | `alembic upgrade head` 1.3 s, `downgrade base` + re-upgrade clean, head `0007`; seed idempotent (1 user, 1 repo) |
| Schema | 10 tables; foreign keys and hot-path columns indexed, except `audit_events` (no secondary index) |
| `pytest` + coverage | 286 passed, 95 % of 2,230 statements (lowest: `cli.py` 0 %, `routes/auth.py` 74 %, `notify.py` 83 %) |
| `ruff check` (0.16.9 defaults) | 32 style findings (Windows adds 59 `EXE002` from bind-mount file modes) |
| `mypy app` | 32 errors in 15 files; the three that looked real (`github.py:54`, `ingest.py:110`, `routes/auth.py:87`) are guarded before use |
| Frontend | no linter; `tsc` 0 errors; 16 tests; entry 329 kB (104 kB gzip), `Overview` 381 kB (110 kB gzip, Recharts), `ui` 156 kB (51 kB gzip), CSS 42 kB |
| Adapters vs `scanners/samples` | baseline 0/0/0; vulnerable 3 Semgrep + 1 Gitleaks + 5 OSV; deterministic fingerprints; original severities kept |
| Policy matrix | 45 engine tests, 37 matrix cases |
| API (Windows, 12 scans / 54 findings) | findings p50 8.6 ms, summary 14.6 ms, scan 7.8 ms |
| CI run 1 on GitHub | success in 48 s; 3 jobs in parallel |
| `scripts/e2e.py` (Windows, Docker scanners) | main PASS → vulnerable BLOCK → fixed PASS; 6/6 planted issues, 0 false positives |

## Appendix B: Phase-by-phase verification (Step 2)

✅ done and verified · ⚠️ partial · ❌ missing. "(fixed: X)" = it was broken and is fixed on this branch.

**Phase 1: Foundation**

| Item | Status | Evidence |
|---|---|---|
| Three services start; `/api/health` | ✅ | `docker-compose.yml` (4 services, healthchecks since `9018e2b`) |
| `.env.example` placeholders only | ✅ (fixed: S4) | `.env.example`; the placeholder JWT secret is now refused (`config.py`, `test_startup_refuses_the_example_jwt_secret`) |
| 8 tables, foreign keys, indexes on repository_id, commit_sha, severity, fingerprint | ✅ | `models.py`; `test_migration_matches_models` |
| Migration on fresh DB; seed | ✅ | 0001–0008 upgrade/downgrade/upgrade; `test_seed_is_idempotent` |
| Log redaction filter masks secrets (test) | ✅ (added: T3) | `test_configured_logging_masks_secrets_from_every_logger` |

**Phase 2: Scanners**

| Item | Status | Evidence |
|---|---|---|
| demo-repo: clean baseline + vulnerable branch (FAKE token, vulnerable dependency, insecure code) | ✅ | `demo-repo/`; walk-through: main 0 findings, vulnerable 9 |
| Scanner versions pinned; samples exist | ✅ (fixed: S3) | `run_scanners.py` `SCANNERS`; `semgrep-pin.txt` (hash-locked); `scanners/samples/` |
| All 3 adapters produce valid NormalizedFinding | ✅ | `test_normalize.py` (24 tests) |
| Original severity preserved | ✅ | `test_semgrep_severity_mapping_keeps_original`, OSV CVSS kept |
| Deterministic fingerprint | ✅ | `test_code_fingerprint_is_tool_rule_repo_file_line`; baseline re-run identical |
| Dedup by fingerprint only | ✅ | `test_dedup_never_merges_by_similar_text` |
| Secrets masked at parse time | ✅ | `test_gitleaks_sample_masks_secret`, `test_no_raw_secret_in_any_normalized_output` |
| Malformed / oversized input rejected | ✅ | `test_malformed_input_rejected`, `test_payload_size_limit`; 413 also for chunked bodies (probed) |
| *The PR can't evade the scanners* | ✅ (fixed: S1, S2) | `test_scanner_commands_ignore_suppressions_from_the_scanned_repo`, `test_pr_cannot_hide_a_committed_secret_with_its_own_gitleaksignore` |

**Phase 3: API**

| Item | Status | Evidence |
|---|---|---|
| Every route exists | ✅ | 35 operations, `docs/api.md`, `test_openapi_documents_all_routes` (checked against the implemented list; the original spec text isn't in the repo) |
| CI auth; idempotent ingestion | ✅ | OIDC + CI token tests; `test_same_upload_twice_is_idempotent`, `test_different_results_for_same_key_conflict` |
| Pagination and filters on every list endpoint | ✅ (fixed: A1) | `test_every_list_endpoint_paginates`, `test_every_list_endpoint_filters` |
| OAuth + JWT login | ⚠️ | `test_callback_*` against a mocked GitHub; NOT VERIFIED live (5.3) |
| Role check on every sensitive route | ✅ | `test_sensitive_routes_reject_lower_roles` (13 routes), `test_every_non_public_route_requires_a_session` (30 routes) |
| Every write audited | ✅ (added: T4) | `test_every_write_route_records_an_audit_event` |

**Phase 4: Policy engine**

| Item | Status | Evidence |
|---|---|---|
| Strict and permissive, versioned, hashed | ✅ | `policies/*.yml`, `PolicyDocument.sha256`, `test_policy_put_creates_audited_versions` |
| Evaluation order matches the spec | ✅ | `engine.py` pipeline; `test_reasons_follow_the_documented_precedence` |
| Fail closed on missing scanner | ✅ | `test_missing_scanner_fails_closed_on_protected_branch`, `test_no_artifacts_at_all_still_uploads_and_blocks` |
| Only active, unexpired, in-scope exceptions | ✅ | `apply_exceptions`; `test_expired_exception_stops_applying...` |
| Decision object complete | ✅ | `test_decision_object_fields_and_reason_details` |
| Engine runs after ingestion | ✅ | `ingest.py` |
| ≥ 20 matrix cases | ✅ | 37 (`test_matrix_has_at_least_20_cases`) |
| Identical input → identical decision | ✅ | `test_identical_input_gives_identical_output`, `test_input_order_does_not_change_output` |

**Phase 5: GitHub**

| Item | Status | Evidence |
|---|---|---|
| Triggers opened/synchronize/reopened | ✅ | `commitshield.yml` (`pull_request_target`) |
| Parallel scanner jobs, timeouts, caching | ✅ | matrix; `timeout-minutes` 15/10; pip + binary caches |
| Minimal `permissions:` | ✅ | `{}` top level; `contents: read`; `id-token: write` only in `decide` |
| No secrets in CI logs | ⚠️ | Runner masks before writing; upload prints decision text only; `test_secret_never_reaches_logs_db_reports_or_api`. Not observed in a real run |
| "CommitShield" check summary correct and redacted | ✅ | `test_upload_publishes_failure_check_with_full_summary` |
| Webhook HMAC constant-time | ✅ | `hmac.compare_digest` in `routes/webhooks.py` |
| Duplicate delivery IDs rejected | ✅ | `test_duplicate_delivery_is_acknowledged_but_not_reprocessed` |
| Branch-protection doc | ✅ | `docs/branch-protection.md` |
| *Publishing never fails an upload* | ✅ (fixed: B2) | `test_unusable_app_key_never_fails_the_upload` |

**Phase 6: UI & motion** (browser: 140 page loads, live API + mock, 360/768/1440 px, dark/light, Chromium)

| Item | Status | Evidence |
|---|---|---|
| Tokens, dark/light | ✅ | `index.css` tokens; both themes audited |
| All components | ✅ | `components/` (AppShell, Charts, DataTable, DecisionBadge, Drawer, FindingDrawer, Pipeline, Toast, ui) |
| Motion items | ✅ | page transition (`main.tsx` `pageVariants`), stagger, CountUp, shield PASS/WARN/BLOCK (`DecisionBadge.tsx`), pipeline, tab underline (`layoutId`), skeletons, login hero |
| Only transform/opacity | ✅ | Measured: running animations touch `opacity`, `transform` only |
| prefers-reduced-motion | ✅ | `MotionConfig reducedMotion="user"`; measured: only `opacity` fades remain |
| 360 / 768 / 1440 px | ✅ (fixed: U1) | No horizontal overflow on any page |
| Focus rings, aria labels, AA contrast | ✅ (fixed: U2) | axe WCAG 2.1 A/AA: 0 violations, live and mock |

**Phase 7: Pages**

| Item | Status | Evidence |
|---|---|---|
| Real API, no leftover mock data | ✅ | Every live page calls the API (except `/login`); mock data only behind `?mock`, now lazy-loaded |
| Loading, empty, error states | ✅ | Skeleton/EmptyState/ErrorState in every data page |
| "Why this decision" links to findings | ✅ | `ScanDetail.tsx` "Show N findings" |
| Secrets masked in the drawer | ✅ | Walk-through: `Secret: ghp_****`, snippet masked, raw token absent from the API |
| Policy editor validates and diffs | ✅ | `/api/policies/validate`; `lib/diff.ts` (3 Vitest cases) |

**Phase 8: Audit, reports, exceptions**

| Item | Status | Evidence |
|---|---|---|
| Audit log append-only | ✅ | DB trigger (migration 0001); no PUT/PATCH/DELETE on audit (route inventory) |
| JSON/CSV/PDF redacted | ✅ | `test_reports_in_json_csv_and_pdf_with_secrets_redacted`, CSV formula guard |
| High/critical need a second approver | ✅ | `test_high_exception_needs_two_different_approvers`; DB CHECK constraints |
| Expired exceptions stop applying | ✅ | `test_expired_exception_stops_applying_and_shows_in_expired_tab` |
| Notifications never contain secrets | ✅ | `test_slack_is_flagged_off_by_default_and_never_sends_finding_text`; PR comment has rule names and counts only |
| *The drawer shows the exception that applies* | ✅ (fixed: B1) | `test_first_seen_and_exceptions_follow_moved_code` |

**Phase 9: Hardening**

| Item | Status | Evidence |
|---|---|---|
| Rate limiting, secure headers | ✅ | `test_rate_limit_*`, `test_security_headers_on_api_responses` |
| Path-traversal, command-injection guards | ✅ | `test_runner_never_reads_outside_the_checkout`, `test_runner_rejects_suspicious_git_ranges`, `test_runner_never_uses_a_shell` |
| Retention job | ✅ | `test_retention_settings_and_purge_keep_latest_and_audit`; Compose `retention` ran ("deleted 0 scans") |
| Reliability: timeout, malformed, duplicate webhook, missing artifact | ✅ | `test_reliability.py`, `test_security.py` (+ hung version probe, B3) |
| E2E BLOCK → fix → PASS | ⚠️ | Windows run at `157d717`; sandbox walk-through after the fixes with OSV replayed (Appendix E); full re-run 5.2 |
| Evaluation report | ✅ | `docs/evaluation.md` |

**Phase 10: Delivery**

| Item | Status | Evidence |
|---|---|---|
| Follow `setup.md` from scratch | ✅ (fixed: S4, O1) | Followed in a clean checkout; step 5's `evaluate.py` needs the Docker scanner images (blocked in the sandbox) |
| Mermaid diagrams match the code | ✅ (fixed: D1) | OIDC arrows, `pull_request_target`, ER with `track_key`/`rate_limit_windows`; rendered with mermaid-cli |
| Demo script accurate | ⚠️ | Reviewed against the code; not rehearsed on GitHub |
| Definition of Done checked | ✅ (fixed: D2) | Section 4; `docs/definition-of-done.md` |

## Appendix C: Cross-cutting checks (Step 3)

- **Dogfood Gitleaks** (pinned binary, whole git history, `demo-repo/` allow-listed): 3 hits, all labelled
  fixtures. There are no real secrets. The working tree also flags the untracked `.env` and `__pycache__`, which are gitignored.
- **Dependencies:** OSV-Scanner couldn't reach `api.osv.dev` here (**NOT VERIFIED**). `pip-audit` (PyPI advisories)
  found none in `backend/requirements.txt`, and `npm audit` found none in the frontend. In the Semgrep lock, pyjwt
  2.13.0 has 9 CVEs (P3).
- **Contracts:** all 20 TypeScript interfaces match the OpenAPI schemas field for field (C1: generate them).
- **Errors:** `{"detail": …}` JSON for 401/404/405/413 (content-length and chunked)/422/429, and now 500 (E1).
- **Dead code, prints, TODOs:**
  - no `print` in the app outside the CLI and seed;
  - no `console.log`;
  - 2 `ponytail` notes, both documented trade-offs;
  - vulture: only framework-registered handlers, plus `PRECEDENCE` (Q1).
- **Types:** mypy 31 errors, mostly `str` where a `Literal` is declared (T1).

## Appendix D: Optimization log (Step 4)

Kept only when measurably better and all tests pass.

- **Kept:**
  - trend from per-scan counts (−33 %) and the keyed summary cache (61.5 → 5.1 ms);
  - audit indexes (39.9 → 7.7 ms);
  - lazy mock data (−7.1 kB gzip entry);
  - multi-stage image (−46 MB);
  - healthchecks.
- **Rejected:**
  - font preload (text appeared ~240 ms later on slow 4G);
  - insert batch size (noise);
  - dropping `.pyc` (slower starts).
- **Checked, nothing to do:**
  - **N+1 queries:** none. The list code uses joins, not per-row lookups. Profiled at scale: the findings page runs 4 queries at 200 rows (session user, scan check, count, page), repositories 3, the audit log 3.
  - **Findings inserts:** already batched, 3 statements for 3,000 rows.
  - **Sessions:** one per request via `get_db`.
  - **Response shapes:** list and detail are already split (`FindingOut`/`FindingDetail`).
  - **Routes:** lazy-loaded.
  - **Icons:** tree-shaken (43 lucide icons in the bundle).
  - **Findings table:** server-paginated at 25 rows, so no virtualization or memoization is needed.
- **CI:** pip, npm and scanner binaries were already cached, jobs parallel, checkout depth 1 (full depth only for
  Gitleaks, which needs PR history). Scan coverage was not reduced anywhere.

## Appendix E: Final verification and demo walk-through (Step 6)

Every Step 1 command was re-run on the final branch; the results are in section 3.

The demo flow in the sandbox used:
- the real, hash-locked Semgrep and the pinned Gitleaks binary, on a fresh `build_demo_repo.py` repository;
- Gitleaks over each PR's full commit range;
- OSV output **replayed** from `scanners/samples/` (its API is blocked here);
- uploads to the running Compose API through `POST /api/scans/results`.

| Step | Decision | Decisive rule | Findings | Risk | Scanners | Scan time |
|---|---|---|---|---|---|---|
| `main` (push) | **PASS** | – | 0 | 0 | all ok | 4.4 s |
| PR `vulnerable-demo` | **BLOCK** | `secret` | 9 (3 Semgrep, 1 Gitleaks, 5 OSV) | 49 | all ok | 4.5 s |
| same PR after `--fix` | **PASS** | – | 0 | 0 | all ok | 4.6 s |

Reasons on the BLOCK:
- `secret` BLOCK (1 finding);
- `severity.critical` BLOCK (1);
- `severity.high` BLOCK (5);
- `severity.medium` WARN (2).

The finding drawer shows `Secret: ghp_****` and a masked snippet; the raw token appears nowhere in the API response.
`check_run: not_configured`, since there is no GitHub App in the sandbox.
