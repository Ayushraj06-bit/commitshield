# CommitShield architecture

```
 Pull request ──► GitHub ──webhook (HMAC)──► CommitShield API ──► "CommitShield" check: queued
      │                                              ▲
      ▼                                              │ POST /api/scans/results (Bearer cst_… token)
 GitHub Actions: CommitShield CI                     │
   scan (semgrep) ─┐                                 │
   scan (gitleaks) ├─► decide: merge artifacts ──────┘
   scan (osv)     ─┘        (secrets masked on runner)
                                                     │
 CommitShield API (FastAPI)                          ▼
   normalize (adapters) → dedup (fingerprint) → policy engine → decision
        │                                              │
        ▼                                              ▼
   PostgreSQL: scans, findings, decisions,     GitHub Checks API (App token: 1 repo, checks:write)
   policies, exceptions, audit_events          PR comment on BLOCK · Slack (flag)
        ▲
        │ REST + session cookie
   React dashboard (Vite, TanStack Query)
```

## Components

| Component | Where | Responsibility |
|---|---|---|
| Scanner runner | `scanners/run_scanners.py` | Runs pinned Semgrep 1.177.0, Gitleaks 8.30.1 and OSV-Scanner 2.6.0: Docker images by digest locally, SHA-256-verified binaries in CI. Captures a few lines of context per finding and masks secrets before anything is written. |
| CI workflow | `demo-repo/app/.github/workflows/commitshield.yml` | Three parallel scanner jobs, then `decide`, which uploads the results and fails on BLOCK. Least-privilege `permissions:`, actions pinned by SHA. |
| Adapters | `backend/app/normalize/` | Turn raw JSON into `NormalizedFinding`: severity mapping (original kept), fingerprint, redaction, validation, size limit. |
| Policy engine | `backend/app/engine.py` + `policies/*.yml` | Pure, deterministic function: completeness → severity → dedup → context → exceptions → rules in precedence → decision. |
| API | `backend/app/routes/` | Ingestion (idempotent), read APIs, policy versions, exceptions, audit trail, reports, system status, GitHub webhooks. |
| GitHub App | `backend/app/github.py`, `checks.py`, `notify.py` | Queued check when a PR opens; the check completes with the decision; PR comment on BLOCK. |
| Dashboard | `frontend/` | Overview, repositories, scans, findings, policy editor, exceptions, audit log, settings. |

## Data model

`repositories` 1─* `scans` 1─1 `decisions`; `scans` 1─* `findings`; `repositories` 1─* `policies` (immutable
versions); `repositories` 1─* `exceptions` (keyed by finding fingerprint); `audit_events` (append-only,
enforced by a database trigger); `webhook_deliveries` (duplicate/replay protection).

## Key design decisions

| Decision | Why |
|---|---|
| Scanners run only in CI; the API only parses JSON | The API never executes or even stores repository code, apart from short masked snippets. |
| Raw output uploaded; the API normalizes | Severity mapping and redaction happen in one trusted place, and adapters can change without touching CI. |
| Fingerprints: tool + rule + repo + file + line (code) or tool + ecosystem + package + advisory (dependencies) | Exact, explainable deduplication; similar-looking text is never merged. |
| Fail closed | A missing, failed or invalid scanner blocks protected branches, and the check stays queued until results arrive. |
| Deterministic rules, no ML | Every decision lists the rule, the finding IDs and a plain-English reason, and can be reproduced from the policy hash. |
| Risk score = weighted sum shown as arithmetic | CommitShield's own explainable metric, not an industry standard. |
