# CommitShield architecture

CommitShield gates pull requests on security findings. GitHub Actions runs pinned scanners, a FastAPI backend
turns their output into one deterministic, explainable decision, and a GitHub App posts that decision as the
required **CommitShield** check. A React dashboard shows the history, the reasons and the audit trail.

## System architecture

```mermaid
flowchart LR
  dev([Developer]) -- opens / updates PR --> gh[(GitHub)]

  subgraph actions["GitHub Actions: CommitShield CI (scanned repo)"]
    direction TB
    s1["scan: Semgrep 1.177.0<br/>SAST"]
    s2["scan: Gitleaks 8.30.1<br/>secrets, PR commit range"]
    s3["scan: OSV-Scanner 2.6.0<br/>dependencies"]
    decide["decide: merge artifacts,<br/>upload, fail on BLOCK"]
    s1 --> decide
    s2 --> decide
    s3 --> decide
  end

  gh -- "pull_request_target event<br/>(main's workflow; PR code only read)" --> actions
  gh -- "webhook (HMAC-SHA256)" --> api

  subgraph backend["CommitShield backend (Docker Compose)"]
    direction TB
    api["FastAPI API<br/>rate limits · secure headers · roles"]
    norm["Adapters<br/>normalize · redact · dedup"]
    engine["Policy engine<br/>deterministic rules"]
    notify["Checks API · PR comment · Slack (flag)"]
    db[("PostgreSQL 16<br/>append-only audit")]
    retention["retention job (daily)"]
    api --> norm --> engine --> db
    engine --> notify
    retention --> db
  end

  decide -- "POST /api/scans/results<br/>GitHub OIDC token (secrets masked on runner)" --> api
  notify -- "check run + comment<br/>(repo-scoped App token)" --> gh

  ui["React dashboard<br/>Vite · TanStack Query · Framer Motion"] -- "REST + session cookie" --> api
  user([Reviewer / maintainer]) --> ui
```

## Pull request sequence

```mermaid
sequenceDiagram
  autonumber
  actor Dev as Developer
  participant GH as GitHub
  participant CI as Actions: CommitShield CI
  participant API as CommitShield API
  participant DB as PostgreSQL

  Dev->>GH: open PR (vulnerable-demo → main)
  par webhook
    GH->>API: pull_request.opened (signed)
    API->>API: verify HMAC, dedupe delivery ID
    API->>GH: create check "CommitShield" = queued
    Note over GH: merge blocked until the check completes (fail closed)
  and CI
    GH->>CI: run workflow
    CI->>CI: 3 parallel scanner jobs (pinned, SHA-256 verified, cached)
    CI->>CI: decide: merge artifacts, mask secrets
    CI->>API: POST /api/scans/results (GitHub OIDC token: workflow_ref = main's commitshield.yml)
  end
  API->>API: validate + size limit, normalize, dedup
  API->>DB: store scan + findings
  API->>API: policy engine: completeness → severity → exceptions → rules → decision
  API->>DB: store decision + audit event
  API->>GH: complete check (success / neutral / failure) + annotations
  API->>GH: PR comment on BLOCK (updated in place)
  API-->>CI: decision JSON
  CI-->>GH: job fails on BLOCK
  Dev->>GH: push fix
  GH->>API: pull_request.synchronize → new queued check
  CI->>API: new upload → PASS → check success → PR mergeable
```

## Data model

```mermaid
erDiagram
  USERS ||--o{ POLICIES : "created_by"
  USERS ||--o{ EXCEPTIONS : "requested / approved"
  USERS ||--o{ AUDIT_EVENTS : "actor (null = system)"
  REPOSITORIES ||--o{ SCANS : has
  REPOSITORIES ||--o{ POLICIES : "versioned"
  REPOSITORIES ||--o{ EXCEPTIONS : "per fingerprint"
  SCANS ||--o{ FINDINGS : has
  SCANS ||--|| DECISIONS : "exactly one"

  USERS {
    int id PK
    bigint github_user_id UK
    string name
    enum role
  }
  REPOSITORIES {
    int id PK
    bigint github_repo_id UK
    string full_name UK
    string default_branch
    jsonb settings_json
    string ci_token_hash UK
    bigint installation_id
  }
  SCANS {
    int id PK
    int repository_id FK
    string commit_sha
    enum scan_type
    int pr_number
    string branch
    string base_branch
    enum status
    string payload_sha256
    jsonb tool_versions_json
    jsonb raw_outputs_json "stdout/stderr per scanner, redacted"
  }
  FINDINGS {
    int id PK
    int scan_id FK
    string fingerprint "line-based, dedup"
    string track_key "content-based, follows moved code"
    enum source_tool
    string rule_id
    enum severity
    string original_severity
    string file_path
    int line_start
    string package
    string advisory_id
    string fixed_version
    text message_redacted
    jsonb snippet
    jsonb source_ids
    enum status
    timestamptz first_seen
    timestamptz last_seen
  }
  DECISIONS {
    int id PK
    int scan_id FK
    string policy_name
    int policy_version
    string policy_hash
    enum outcome
    string decisive_rule
    int risk_score
    jsonb reasons_json
    jsonb counts_by_severity
    jsonb scanner_statuses
  }
  POLICIES {
    int id PK
    int repository_id FK
    int version
    jsonb policy_json
    string policy_hash
    int created_by FK
  }
  EXCEPTIONS {
    int id PK
    string fingerprint
    string track_key
    int repository_id FK
    text reason
    string severity
    int required_approvals
    int requested_by FK
    int approved_by FK
    int second_approver_id FK
    timestamptz expires_at
    enum status
  }
  AUDIT_EVENTS {
    int id PK
    int actor_id FK
    string event_type
    string object_type
    string object_id
    jsonb metadata_redacted
    timestamptz created_at
  }
  WEBHOOK_DELIVERIES {
    int id PK
    string delivery_id UK
    string payload_sha256
    string event
    enum status
    int attempts
  }
  RATE_LIMIT_WINDOWS {
    string key PK "rule | client IP"
    bigint window PK "unix minute"
    int count
  }
```

Constraints in the database, not just in code:

- the idempotency key `(repository_id, commit_sha, scan_type)` is unique for non-superseded scans
- one decision per scan
- enums are CHECK constraints
- exceptions can't be self-approved, and high/critical ones need two distinct approvers
- `audit_events` rejects UPDATE, DELETE and TRUNCATE

## Components

| Component | Where | Responsibility |
|---|---|---|
| Scanner runner | `scanners/run_scanners.py` | Pinned scanners: Docker images by digest locally, SHA-256-verified binaries in CI. Captures a few lines of context per finding (inside the checkout only) and masks secrets before writing anything. |
| CI workflow | `demo-repo/app/.github/workflows/commitshield.yml` | Parallel scanner jobs with timeouts and caching, then `decide`. Least-privilege `permissions:`, actions pinned by SHA. |
| Adapters | `backend/app/normalize/` | Raw JSON to `NormalizedFinding`: severity mapping (original kept), fingerprint, redaction, validation, size limit. |
| Policy engine | `backend/app/engine.py` + `policies/*.yml` | Pure function: completeness → severity → dedup → context → exceptions → rules in precedence → decision. |
| API | `backend/app/routes/` | Idempotent ingestion, read APIs, policy versions, exceptions, audit, reports (JSON/CSV/PDF), system status, webhooks. |
| GitHub App | `backend/app/github.py`, `checks.py`, `notify.py` | Queued check on PR open, completed check with the decision, one PR comment per PR on BLOCK. |
| Hardening | `backend/app/security.py`, `redact.py` | Rate limits, security headers, redaction in logs, DB, API and reports. |
| Dashboard | `frontend/` | Overview, repositories, scans (pipeline, reasons, findings), policy editor, exceptions, audit log, settings. |

## Key design decisions

| Decision | Why |
|---|---|
| Scanners run only in CI; the API only parses JSON | The API never executes repository code and stores only short masked snippets. |
| Raw output uploaded; the API normalizes | Severity mapping and redaction happen in one trusted place; adapters change without touching CI. |
| Fingerprints: tool + rule + repo + file + line (code) or tool + ecosystem + package + advisory (dependencies) | Exact, explainable dedup that never merges on similar text. |
| Fail closed | A missing, failed or invalid scanner blocks protected branches, and the check stays queued until results arrive. |
| Deterministic rules, no ML | Every decision lists rule, finding IDs and a plain-English reason, and is reproducible from the policy hash. |
| Risk score = weighted sum, shown as arithmetic | CommitShield's own explainable metric, not an industry standard. |
