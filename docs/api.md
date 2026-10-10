# CommitShield API reference

Generated from `docs/openapi.json` (API 0.8.0) by `scripts/gen_api_docs.py`. Interactive docs: `http://localhost:8000/docs`.

Risk-aware secure code integration. CI uploads raw Semgrep, Gitleaks and OSV-Scanner output; the API normalizes it, applies the repository policy and returns PASS / WARN / BLOCK with reasons.

Auth: dashboard users sign in with GitHub (session cookie, or `Authorization: Bearer <session JWT>`). CI uploads authenticate with a GitHub OIDC token from the repository's CommitShield workflow on its default branch (or, for local tools, a per-repository `Bearer cst_...` token).

Auth column: **session** = GitHub sign-in cookie or `Authorization: Bearer <session JWT>`; **role+** = that role or higher (admin > maintainer > reviewer > developer).

| Method | Path | Auth | Summary |
|---|---|---|---|
| GET | [`/api/auth/github/login`](#get-api-auth-github-login) | none | Github Login |
| GET | [`/api/auth/github/callback`](#get-api-auth-github-callback) | OAuth state cookie | Github Callback |
| GET | [`/api/auth/me`](#get-api-auth-me) | session | Me |
| POST | [`/api/auth/logout`](#post-api-auth-logout) | session | Logout |
| GET | [`/api/repositories`](#get-api-repositories) | session | List Repositories |
| POST | [`/api/repositories`](#post-api-repositories) | session, admin+ | Create Repository |
| GET | [`/api/repositories/{repository_id}`](#get-api-repositories-repository_id) | session | Get Repository |
| POST | [`/api/repositories/{repository_id}/ci-token`](#post-api-repositories-repository_id-ci-token) | session, admin+ | Rotate Ci Token |
| GET | [`/api/repositories/{repository_id}/scans`](#get-api-repositories-repository_id-scans) | session | List Scans |
| GET | [`/api/repositories/{repository_id}/policy`](#get-api-repositories-repository_id-policy) | session, maintainer+ | Get Policy |
| PUT | [`/api/repositories/{repository_id}/policy`](#put-api-repositories-repository_id-policy) | session, maintainer+ | Put Policy |
| GET | [`/api/repositories/{repository_id}/policy/versions`](#get-api-repositories-repository_id-policy-versions) | session, maintainer+ | Policy Versions |
| GET | [`/api/repositories/{repository_id}/policy/summary`](#get-api-repositories-repository_id-policy-summary) | session | Policy Summary |
| PATCH | [`/api/repositories/{repository_id}/settings`](#patch-api-repositories-repository_id-settings) | session, admin+ | Update Settings |
| POST | [`/api/policies/validate`](#post-api-policies-validate) | session, maintainer+ | Validate Policy |
| GET | [`/api/policies/templates`](#get-api-policies-templates) | session | List Templates |
| POST | [`/api/scans/results`](#post-api-scans-results) | GitHub OIDC token (or CI token `Bearer cst_…`) | Upload Results |
| GET | [`/api/scans/{scan_id}`](#get-api-scans-scan_id) | session | Get Scan |
| GET | [`/api/scans/{scan_id}/decision`](#get-api-scans-scan_id-decision) | session | Get Decision |
| GET | [`/api/scans/{scan_id}/raw-output`](#get-api-scans-scan_id-raw-output) | session | Get Raw Output |
| GET | [`/api/scans/{scan_id}/findings`](#get-api-scans-scan_id-findings) | session | List Findings |
| GET | [`/api/findings/{finding_id}`](#get-api-findings-finding_id) | session | Get Finding |
| GET | [`/api/scans/{scan_id}/report`](#get-api-scans-scan_id-report) | session | Scan Report |
| POST | [`/api/findings/{finding_id}/exceptions`](#post-api-findings-finding_id-exceptions) | session | Request Exception |
| GET | [`/api/exceptions`](#get-api-exceptions) | session | List Exceptions |
| POST | [`/api/exceptions/{exception_id}/approve`](#post-api-exceptions-exception_id-approve) | session, reviewer+ | Approve |
| POST | [`/api/exceptions/{exception_id}/reject`](#post-api-exceptions-exception_id-reject) | session, reviewer+ | Reject |
| POST | [`/api/exceptions/{exception_id}/revoke`](#post-api-exceptions-exception_id-revoke) | session | Revoke |
| GET | [`/api/dashboard/summary`](#get-api-dashboard-summary) | session | Summary |
| GET | [`/api/audit-events`](#get-api-audit-events) | session, reviewer+ | List Audit Events |
| GET | [`/api/system/status`](#get-api-system-status) | session | System Status |
| POST | [`/api/system/retention/run`](#post-api-system-retention-run) | session, admin+ | Run Retention |
| GET | [`/api/users`](#get-api-users) | session, admin+ | List Users |
| PATCH | [`/api/users/{user_id}/role`](#patch-api-users-user_id-role) | session, admin+ | Change Role |
| POST | [`/api/webhooks/github`](#post-api-webhooks-github) | HMAC `X-Hub-Signature-256` | Github Webhook |
| GET | [`/api/health`](#get-api-health) | none | Health |

## Auth

<a id="get-api-auth-github-login"></a>
### `GET /api/auth/github/login`

**Auth:** none

Redirects to GitHub. Only public profile data is requested (no OAuth scopes).

**Responses:** `302` object Successful Response

<a id="get-api-auth-github-callback"></a>
### `GET /api/auth/github/callback`

**Auth:** OAuth state cookie

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `code` | query | string | yes |  |
| `state` | query | string | yes |  |

**Responses:** `302` object Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-auth-me"></a>
### `GET /api/auth/me`

**Auth:** session

**Responses:** `200` UserOut Successful Response

<a id="post-api-auth-logout"></a>
### `POST /api/auth/logout`

**Auth:** session

**Responses:** `204`  Successful Response

## Repositories

<a id="get-api-repositories"></a>
### `GET /api/repositories`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `q` | query | string | null |  | Name contains (any case) |
| `page` | query | integer |  |  |
| `page_size` | query | integer |  |  |

**Responses:** `200` Page_RepositoryOut_ Successful Response; `422` HTTPValidationError Validation Error

<a id="post-api-repositories"></a>
### `POST /api/repositories`

**Auth:** session, admin+

**Body** (`application/json`): `RepositoryCreate`

**Responses:** `201` RepositoryOut Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-repositories-repository_id"></a>
### `GET /api/repositories/{repository_id}`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Responses:** `200` RepositoryOut Successful Response; `422` HTTPValidationError Validation Error

<a id="post-api-repositories-repository_id-ci-token"></a>
### `POST /api/repositories/{repository_id}/ci-token`

**Auth:** session, admin+

Issue a new CI upload token (the old one stops working). Only its SHA-256 is stored.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Responses:** `200` CITokenOut Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-repositories-repository_id-scans"></a>
### `GET /api/repositories/{repository_id}/scans`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |
| `scan_type` | query | string | null |  |  |
| `outcome` | query | string | null |  |  |
| `pr_number` | query | integer | null |  |  |
| `branch` | query | string | null |  |  |
| `page` | query | integer |  |  |
| `page_size` | query | integer |  |  |

**Responses:** `200` Page_ScanOut_ Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-repositories-repository_id-policy"></a>
### `GET /api/repositories/{repository_id}/policy`

**Auth:** session, maintainer+

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Responses:** `200` PolicyOut Successful Response; `422` HTTPValidationError Validation Error

<a id="put-api-repositories-repository_id-policy"></a>
### `PUT /api/repositories/{repository_id}/policy`

**Auth:** session, maintainer+

Save a new policy version (YAML or JSON). Versions are immutable and hashed; every decision
records the policy name, version and hash it was judged by.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Body** (`application/json`): `PolicyDocument`
**Body** (`application/yaml`): `string`

**Responses:** `200` PolicyOut Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-repositories-repository_id-policy-versions"></a>
### `GET /api/repositories/{repository_id}/policy/versions`

**Auth:** session, maintainer+

Every saved version, newest first, ending with version 0 (the strict template the repo started on).

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Responses:** `200` list[PolicyVersion] Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-repositories-repository_id-policy-summary"></a>
### `GET /api/repositories/{repository_id}/policy/summary`

**Auth:** session

What the current policy does, readable by every signed-in user (editing stays maintainer+).

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Responses:** `200` PolicySummary Successful Response; `422` HTTPValidationError Validation Error

<a id="patch-api-repositories-repository_id-settings"></a>
### `PATCH /api/repositories/{repository_id}/settings`

**Auth:** session, admin+

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | path | integer | yes |  |

**Body** (`application/json`): `RepositorySettings`

**Responses:** `200` RepositoryOut Successful Response; `422` HTTPValidationError Validation Error

<a id="post-api-policies-validate"></a>
### `POST /api/policies/validate`

**Auth:** session, maintainer+

Dry run for the policy editor: validates without saving and returns the hash it would get.

**Body** (`application/yaml`): `string`
**Body** (`application/json`): `object`

**Responses:** `200` PolicyValidation Successful Response

<a id="get-api-policies-templates"></a>
### `GET /api/policies/templates`

**Auth:** session

The YAML policies shipped in /policies. Repositories without a saved policy use 'strict'.

**Responses:** `200` list[PolicyTemplate] Successful Response

## Scans

<a id="post-api-scans-results"></a>
### `POST /api/scans/results`

**Auth:** GitHub OIDC token (or CI token `Bearer cst_…`)

CI upload. Auth: a GitHub Actions OIDC token from the repository's CommitShield workflow on its default
branch (preferred), or a per-repository CI token `Bearer cst_...`. Idempotent on repository + commit_sha + scan_type.

Raw scanner JSON is normalized, deduplicated and redacted here, then judged by the repository's
current policy. Missing, failed or malformed scanner output fails closed on protected branches.
The decision is then published as the "CommitShield" check run on the commit (GitHub App).

**Body** (`application/json`): `UploadPayload`

**Responses:** `201` UploadResult Successful Response; `200` UploadResult Replay: identical results were already recorded; `401`  Missing or invalid CI credentials (OIDC token or CI token); `403`  Credentials belong to a different repository, or the OIDC token is not from the repository's CommitShield workflow on its default branch; `409`  Different results already recorded for this commit and scan type; `413`  Upload larger than MAX_UPLOAD_BYTES; `422` HTTPValidationError Validation Error

<a id="get-api-scans-scan_id"></a>
### `GET /api/scans/{scan_id}`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `scan_id` | path | integer | yes |  |

**Responses:** `200` ScanDetail Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-scans-scan_id-decision"></a>
### `GET /api/scans/{scan_id}/decision`

**Auth:** session

The stored decision: outcome, reasons (rule, finding IDs, explanation), counts, scanner statuses.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `scan_id` | path | integer | yes |  |

**Responses:** `200` DecisionDoc Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-scans-scan_id-raw-output"></a>
### `GET /api/scans/{scan_id}/raw-output`

**Auth:** session

What each scanner printed: stdout (the JSON CI uploaded, or a failed run's output) and stderr, with
secret-looking values masked, plus the scanner's status and exit code. Empty for scans uploaded before
CommitShield kept raw output.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `scan_id` | path | integer | yes |  |

**Responses:** `200` list[RawScannerOutput] Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-scans-scan_id-findings"></a>
### `GET /api/scans/{scan_id}/findings`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `scan_id` | path | integer | yes |  |
| `severity` | query | list[Severity] | null |  | Repeat to match several |
| `tool` | query | string | null |  |  |
| `status` | query | string | null |  |  |
| `file` | query | string | null |  | File path prefix |
| `page` | query | integer |  |  |
| `page_size` | query | integer |  |  |

**Responses:** `200` Page_FindingOut_ Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-findings-finding_id"></a>
### `GET /api/findings/{finding_id}`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `finding_id` | path | integer | yes |  |

**Responses:** `200` FindingDetail Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-scans-scan_id-report"></a>
### `GET /api/scans/{scan_id}/report`

**Auth:** session

Export a scan: decision, reasons, counts, policy and tool versions, and findings. Secrets redacted.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `scan_id` | path | integer | yes |  |
| `format` | query | string |  |  |

**Responses:** `200`  The report file (attachment); `422` HTTPValidationError Validation Error

## Exceptions

<a id="post-api-findings-finding_id-exceptions"></a>
### `POST /api/findings/{finding_id}/exceptions`

**Auth:** session

Ask for this finding (by fingerprint, in this repository) to be waived until `expires_at`.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `finding_id` | path | integer | yes |  |

**Body** (`application/json`): `ExceptionCreate`

**Responses:** `201` ExceptionOut Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-exceptions"></a>
### `GET /api/exceptions`

**Auth:** session

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `repository_id` | query | integer | null |  |  |
| `state` | query | string | null |  |  |
| `page` | query | integer |  |  |
| `page_size` | query | integer |  |  |

**Responses:** `200` Page_ExceptionOut_ Successful Response; `422` HTTPValidationError Validation Error

<a id="post-api-exceptions-exception_id-approve"></a>
### `POST /api/exceptions/{exception_id}/approve`

**Auth:** session, reviewer+

Reviewer or above, never the requester. High/critical need two different approvers; the exception
becomes active only with the last required approval. The database enforces these rules too.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `exception_id` | path | integer | yes |  |

**Responses:** `200` ExceptionOut Successful Response; `422` HTTPValidationError Validation Error

<a id="post-api-exceptions-exception_id-reject"></a>
### `POST /api/exceptions/{exception_id}/reject`

**Auth:** session, reviewer+

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `exception_id` | path | integer | yes |  |

**Responses:** `200` ExceptionOut Successful Response; `422` HTTPValidationError Validation Error

<a id="post-api-exceptions-exception_id-revoke"></a>
### `POST /api/exceptions/{exception_id}/revoke`

**Auth:** session

Reviewers can revoke any exception; the requester can withdraw their own.

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `exception_id` | path | integer | yes |  |

**Responses:** `200` ExceptionOut Successful Response; `422` HTTPValidationError Validation Error

## Dashboard

<a id="get-api-dashboard-summary"></a>
### `GET /api/dashboard/summary`

**Auth:** session

Same for every signed-in user, so one cached copy is shared until the data it depends on changes.

**Responses:** `200` DashboardSummary Successful Response

## System

<a id="get-api-audit-events"></a>
### `GET /api/audit-events`

**Auth:** session, reviewer+

Append-only audit trail, newest first. `event_type` matches a prefix (e.g. `exception.`).

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `event_type` | query | string | null |  |  |
| `object_type` | query | string | null |  |  |
| `object_id` | query | string | null |  |  |
| `actor_id` | query | integer | null |  |  |
| `page` | query | integer |  |  |
| `page_size` | query | integer |  |  |

**Responses:** `200` Page_AuditEventOut_ Successful Response; `422` HTTPValidationError Validation Error

<a id="get-api-system-status"></a>
### `GET /api/system/status`

**Auth:** session

Integrations and the scanner versions actually seen in recent CI runs.

**Responses:** `200` SystemStatus Successful Response

<a id="post-api-system-retention-run"></a>
### `POST /api/system/retention/run`

**Auth:** session, admin+

Delete scan history older than each repository's retention period (latest scan always kept).
Audit events are never deleted.

**Responses:** `200` RetentionResult Successful Response

## Users

<a id="get-api-users"></a>
### `GET /api/users`

**Auth:** session, admin+

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `role` | query | string | null |  |  |
| `page` | query | integer |  |  |
| `page_size` | query | integer |  |  |

**Responses:** `200` Page_UserOut_ Successful Response; `422` HTTPValidationError Validation Error

<a id="patch-api-users-user_id-role"></a>
### `PATCH /api/users/{user_id}/role`

**Auth:** session, admin+

| Parameter | In | Type | Required | Notes |
|---|---|---|---|---|
| `user_id` | path | integer | yes |  |

**Body** (`application/json`): `RoleUpdate`

**Responses:** `200` UserOut Successful Response; `422` HTTPValidationError Validation Error

## Webhooks

<a id="post-api-webhooks-github"></a>
### `POST /api/webhooks/github`

**Auth:** HMAC `X-Hub-Signature-256`

GitHub App webhook. Rejects unsigned or badly signed requests. A delivery that was already
processed (same delivery ID, or same body replayed under a new ID) is acknowledged and skipped;
a delivery that failed earlier is processed again when GitHub redelivers it.

**Responses:** `200` object Successful Response; `422` HTTPValidationError Validation Error

## Health

<a id="get-api-health"></a>
### `GET /api/health`

**Auth:** none

**Responses:** `200` object Successful Response

## Schemas

### CITokenOut

| Field | Type | Required | Notes |
|---|---|---|---|
| `repository_id` | integer | yes |  |
| `token` | string | yes | Shown once. For local uploads (COMMITSHIELD_TOKEN); CI uses GitHub OIDC. |

### DashboardSummary

| Field | Type | Required | Notes |
|---|---|---|---|
| `totals` | Totals | yes |  |
| `recent_scans` | list[RecentScan] | yes |  |
| `severity_trend` | list[TrendPoint] | yes | Findings per day by severity, last 30 days (UTC) |
| `outcomes_30d` | object | yes |  |
| `outcome_ratio_30d` | object | yes |  |
| `top_risky_repos` | list[RiskyRepo] | yes | Ranked by risk score of each repo's latest scan |

### DecisionDoc

| Field | Type | Required | Notes |
|---|---|---|---|
| `scan_id` | integer | yes |  |
| `repository` | string | yes |  |
| `commit_sha` | string | yes |  |
| `policy_name` | string | yes |  |
| `policy_version` | integer | yes |  |
| `policy_hash` | string | yes |  |
| `decision` | string | yes |  |
| `decisive_rule` | string | null | yes |  |
| `decision_reasons` | list[Reason] | yes |  |
| `counts_by_severity` | object | yes |  |
| `risk_score` | integer | yes |  |
| `scanner_statuses` | list[ScannerStatus] | yes |  |
| `evaluated_at` | string | yes |  |

### ExceptionCreate

| Field | Type | Required | Notes |
|---|---|---|---|
| `reason` | string | yes |  |
| `expires_at` | string | yes | Must be in the future and at most 90 days away |

### ExceptionOut

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | integer | yes |  |
| `fingerprint` | string | yes |  |
| `repository_id` | integer | yes |  |
| `summary` | string | yes |  |
| `reason` | string | yes |  |
| `severity` | string | yes |  |
| `status` | string | yes |  |
| `state` | string | yes |  |
| `active` | boolean | yes | approved and not yet expired: the policy engine applies it |
| `required_approvals` | integer | yes | 2 for high/critical findings |
| `approvals` | integer | yes |  |
| `requested_by` | integer | yes |  |
| `requested_by_name` | string | yes |  |
| `approved_by` | integer | null | yes |  |
| `approved_by_name` | string | null | yes |  |
| `second_approver_id` | integer | null | yes |  |
| `second_approver_name` | string | null | yes |  |
| `expires_at` | string | yes |  |
| `created_at` | string | yes |  |
| `decided_at` | string | null | yes |  |

### FindingDetail

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | integer | yes |  |
| `scan_id` | integer | yes |  |
| `fingerprint` | string | yes |  |
| `source_tool` | string | yes |  |
| `rule_id` | string | yes |  |
| `severity` | Severity | yes |  |
| `original_severity` | string | null | yes |  |
| `confidence` | string | null | yes |  |
| `file_path` | string | null | yes |  |
| `line_start` | integer | null | yes |  |
| `ecosystem` | string | null | yes |  |
| `package` | string | null | yes |  |
| `package_version` | string | null | yes |  |
| `advisory_id` | string | null | yes |  |
| `fixed_version` | string | null | yes |  |
| `message_redacted` | string | yes |  |
| `status` | string | yes |  |
| `remediation` | string | null | yes |  |
| `reference_url` | string | null | yes |  |
| `snippet` | Snippet | null | yes | Code around the finding, captured in CI, secrets masked |
| `source_ids` | list[string] | yes |  |
| `first_seen` | string | yes |  |
| `last_seen` | string | yes |  |
| `repository_id` | integer | yes |  |
| `repository` | string | yes |  |
| `commit_sha` | string | yes |  |
| `exception` | ExceptionOut | null |  | Latest exception for this fingerprint |

### HTTPValidationError

| Field | Type | Required | Notes |
|---|---|---|---|
| `detail` | list[ValidationError] |  |  |

### Page_AuditEventOut_

| Field | Type | Required | Notes |
|---|---|---|---|
| `items` | list[AuditEventOut] | yes |  |
| `total` | integer | yes |  |
| `page` | integer | yes |  |
| `page_size` | integer | yes |  |

### Page_ExceptionOut_

| Field | Type | Required | Notes |
|---|---|---|---|
| `items` | list[ExceptionOut] | yes |  |
| `total` | integer | yes |  |
| `page` | integer | yes |  |
| `page_size` | integer | yes |  |

### Page_FindingOut_

| Field | Type | Required | Notes |
|---|---|---|---|
| `items` | list[FindingOut] | yes |  |
| `total` | integer | yes |  |
| `page` | integer | yes |  |
| `page_size` | integer | yes |  |

### Page_RepositoryOut_

| Field | Type | Required | Notes |
|---|---|---|---|
| `items` | list[RepositoryOut] | yes |  |
| `total` | integer | yes |  |
| `page` | integer | yes |  |
| `page_size` | integer | yes |  |

### Page_ScanOut_

| Field | Type | Required | Notes |
|---|---|---|---|
| `items` | list[ScanOut] | yes |  |
| `total` | integer | yes |  |
| `page` | integer | yes |  |
| `page_size` | integer | yes |  |

### Page_UserOut_

| Field | Type | Required | Notes |
|---|---|---|---|
| `items` | list[UserOut] | yes |  |
| `total` | integer | yes |  |
| `page` | integer | yes |  |
| `page_size` | integer | yes |  |

### PolicyDocument

| Field | Type | Required | Notes |
|---|---|---|---|
| `name` | string | yes |  |
| `description` | string |  |  |
| `protected_branches` | list[string] | yes |  |
| `required_scanners` | list[string] | yes |  |
| `fail_open` | boolean |  |  |
| `unknown_severity_as` | Severity | yes |  |
| `exceptions_can_waive` | list[string] |  |  |
| `actions` | Actions | yes |  |
| `risk_weights` | object |  |  |

### PolicyOut

| Field | Type | Required | Notes |
|---|---|---|---|
| `repository_id` | integer | yes |  |
| `version` | integer | yes | 0 = the built-in strict template (no policy saved yet) |
| `is_default` | boolean | yes |  |
| `policy_hash` | string | yes |  |
| `policy` | PolicyDocument | yes |  |
| `policy_yaml` | string | yes |  |
| `created_by` | integer | null |  |  |
| `created_at` | string | null |  |  |

### PolicySummary

| Field | Type | Required | Notes |
|---|---|---|---|
| `repository_id` | integer | yes |  |
| `name` | string | yes |  |
| `version` | integer | yes |  |
| `is_default` | boolean | yes |  |
| `policy_hash` | string | yes |  |
| `protected_branches` | list[string] | yes |  |
| `fail_open` | boolean | yes |  |
| `exceptions_can_waive` | list[string] | yes |  |
| `actions` | object | yes |  |

### PolicyTemplate

| Field | Type | Required | Notes |
|---|---|---|---|
| `name` | string | yes |  |
| `policy_hash` | string | yes |  |
| `policy` | PolicyDocument | yes |  |
| `policy_yaml` | string | yes |  |

### PolicyValidation

| Field | Type | Required | Notes |
|---|---|---|---|
| `valid` | boolean | yes |  |
| `policy_hash` | string | null |  |  |
| `errors` | list[object] |  |  |

### PolicyVersion

| Field | Type | Required | Notes |
|---|---|---|---|
| `version` | integer | yes |  |
| `name` | string | yes |  |
| `policy_hash` | string | yes |  |
| `policy_yaml` | string | yes |  |
| `created_by_name` | string | null | yes |  |
| `created_at` | string | null | yes |  |

### RawScannerOutput

| Field | Type | Required | Notes |
|---|---|---|---|
| `tool` | string | yes |  |
| `status` | string | yes |  |
| `exit_code` | integer | null | yes |  |
| `stdout` | string | null | yes | The scanner JSON as CI uploaded it (or a failed run's output), with secret-looking values masked |
| `stderr` | string | null | yes |  |

### RepositoryCreate

| Field | Type | Required | Notes |
|---|---|---|---|
| `github_repo_id` | integer | yes |  |
| `full_name` | string | yes |  |
| `default_branch` | string |  |  |

### RepositoryOut

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | integer | yes |  |
| `github_repo_id` | integer | yes |  |
| `full_name` | string | yes |  |
| `default_branch` | string | yes |  |
| `has_ci_token` | boolean | yes |  |
| `app_installed` | boolean |  |  |
| `retention_days` | integer | null |  | None = the system default |
| `latest_scan_id` | integer | null |  |  |
| `latest_outcome` | string | null |  |  |
| `latest_risk_score` | integer | null |  |  |
| `latest_scan_at` | string | null |  |  |

### RepositorySettings

| Field | Type | Required | Notes |
|---|---|---|---|
| `retention_days` | integer | null | yes | None = use the system default |

### RetentionResult

| Field | Type | Required | Notes |
|---|---|---|---|
| `scans_deleted` | integer | yes |  |
| `findings_deleted` | integer | yes |  |

### RoleUpdate

| Field | Type | Required | Notes |
|---|---|---|---|
| `role` | string | yes |  |

### ScanDetail

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | integer | yes |  |
| `repository_id` | integer | yes |  |
| `commit_sha` | string | yes |  |
| `scan_type` | string | yes |  |
| `branch` | string | yes |  |
| `base_branch` | string | null | yes |  |
| `pr_number` | integer | null | yes |  |
| `status` | string | yes |  |
| `started_at` | string | yes |  |
| `completed_at` | string | null | yes |  |
| `outcome` | string | null | yes |  |
| `risk_score` | integer | null | yes |  |
| `repository` | string | yes |  |
| `tool_versions` | object | yes |  |
| `finding_count` | integer | yes |  |
| `decision` | DecisionDoc | null | yes |  |

### SystemStatus

| Field | Type | Required | Notes |
|---|---|---|---|
| `api_version` | string | yes |  |
| `database` | string | yes |  |
| `github_app_configured` | boolean | yes |  |
| `webhook_configured` | boolean | yes |  |
| `oauth_configured` | boolean | yes |  |
| `default_retention_days` | integer | yes |  |
| `scanners` | list[ScannerSeen] | yes | Versions reported by the most recent scans |
| `webhook_deliveries_7d` | object | yes |  |

### UploadPayload

| Field | Type | Required | Notes |
|---|---|---|---|
| `repository` | string | yes |  |
| `commit_sha` | string | yes |  |
| `scan_type` | string | yes |  |
| `branch` | string | yes |  |
| `base_branch` | string | null |  | PR target branch |
| `pr_number` | integer | null |  |  |
| `manifest` | Manifest | yes |  |
| `results` | object |  | Raw scanner JSON keyed by tool name |

### UploadResult

| Field | Type | Required | Notes |
|---|---|---|---|
| `scan_id` | integer | yes |  |
| `created` | boolean | yes |  |
| `finding_count` | integer | yes |  |
| `check_run` | string | yes | What happened to the CommitShield check run; failures never fail the upload |
| `notifications` | object |  | pr_comment / slack: sent, skipped or failed |
| `decision` | DecisionDoc | yes |  |

### UserOut

| Field | Type | Required | Notes |
|---|---|---|---|
| `id` | integer | yes |  |
| `github_user_id` | integer | yes |  |
| `name` | string | yes |  |
| `role` | string | yes |  |
| `created_at` | string | yes |  |
