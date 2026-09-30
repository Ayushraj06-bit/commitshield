# CommitShield threat model (STRIDE)

**Assets:** the merge gate (the check verdict), secrets found in code, CI credentials, the GitHub App private key,
session tokens, audit history, policies.

**Trust boundaries:** GitHub ↔ API (webhooks, Checks API); CI runner ↔ API (uploads); browser ↔ API;
API ↔ PostgreSQL.

| Threat | Example | Mitigation | Where |
|---|---|---|---|
| **S**poofing: fake webhook | Attacker posts a `pull_request` event | HMAC SHA-256 over the raw body, constant-time compare; refused when no secret is configured | `routes/webhooks.py` |
| Spoofing: fake upload | Upload clean results for another repo, or from a PR's own workflow | GitHub OIDC token (signature, issuer, audience, expiry checked): `repository_id` must be registered and `workflow_ref` must be `.github/workflows/commitshield.yml` on the default branch via `pull_request_target`/`push`. Optional per-repo `cst_` tokens (SHA-256 stored; `ALLOW_CI_TOKENS=false` disables them). Repo mismatch → 403 | `auth.py`, `oidc.py`, `ingest.py` |
| Tampering: a PR hides its own findings | Adds `.gitleaksignore`, `.gitleaks.toml`, `gitleaks:allow`, `nosemgrep`, `.semgrepignore`, `osv-scanner.toml`, or puts code in a directory the scanner skips | Tooling and scanner configs come from the default-branch checkout; PR suppressions are ignored; Gitleaks reads history from `.git`; nothing is excluded from Semgrep | `run_scanners.py`, `tests/test_ci_scripts.py` |
| Tampering: CI supply chain | A new release of a scanner dependency changes the scan job | Semgrep and every dependency hash-locked (`pip --require-hashes`); release binaries SHA-256 verified; actions pinned by commit SHA | `semgrep-pin.txt`, workflows |
| Spoofing: forged session | The API runs with the `.env.example` JWT secret | Startup refuses the placeholder; secrets are never echoed in config errors | `config.py` |
| Spoofing: fake check | A workflow creates a status named "CommitShield" | Branch protection pins the check's **source** to the App | `docs/branch-protection.md` |
| **T**ampering: replayed webhook | Resend a captured delivery | Delivery ID and body hash are recorded; duplicates are acknowledged, not processed; a finished check is never reset | `webhook_deliveries` |
| Tampering: audit history | Admin edits the log | A database trigger blocks UPDATE, DELETE and TRUNCATE; retention never touches audit events | migration 0001 |
| Tampering: policy | Silent policy change | Immutable versions, SHA-256 hash, `policy.updated` audit event, maintainer role required; every decision records name, version and hash | `routes/repositories.py` |
| **R**epudiation | "I didn't approve that" | Every write is audited with actor and time; exceptions record both approvers | `audit.py` |
| **I**nformation disclosure: secret values | A secret shows up in logs, the UI or a PR comment | Masked on the runner, again in the adapters, in every model text field, in logs (filter), in reports, check runs and audit metadata; PR comments and Slack carry no finding text at all | `redact.py`, `run_scanners.py`, `notify.py` |
| Disclosure: validation errors echo input | A 422 response repeats a submitted secret | Custom handler strips `input` from validation errors; scanner rejections report location and type only | `main.py`, `normalize/__init__.py` |
| Disclosure: over-privileged tokens | A leaked App token reads code | App permissions are Checks write, Pull requests write and Metadata read only; installation tokens are scoped per call to one repo | `github.py` |
| **D**enial of service | Huge upload, or a YAML billion-laughs policy | 25 MB body limit enforced while streaming; 64 KB policy limit; YAML aliases rejected | `main.py`, `policy.py` |
| DoS: scanner outage | Scanner fails, so the PR can't be judged | Fail closed on protected branches; a CI re-run supersedes the incomplete scan | `engine.py`, `ingest.py` |
| **E**levation of privilege | Developer approves their own exception | Reviewer role required; requester can't approve; high/critical need two distinct approvers (enforced by DB CHECK constraints too) | `routes/exceptions.py`, migration 0006 |
| Elevation: stale role in session | Demoted user keeps admin via JWT | The role is read from the database on every request | `auth.py` |
| CSRF on dashboard writes | Cross-site form posts a policy | HttpOnly, Secure, SameSite=Lax session cookie; CORS allow-list; JSON bodies | `auth.py`, `main.py` |
| Spreadsheet injection | Finding text `=HYPERLINK(...)` in a CSV export | Cells starting with `= + - @` are prefixed with `'` | `reports.py` |

## Accepted risks (known limitations)

1. **Write access to the default branch.** A pull request can't change how it is scanned (`pull_request_target`
   runs the default branch's workflow and the API accepts only that workflow's OIDC tokens), but someone who
   can push or merge to `main` can change the workflow or `.commitshield/`.
   *Mitigations:* a branch ruleset on `main`, CODEOWNERS on `.github/` and `.commitshield/` with "Require
   review from Code Owners". CI tokens, if still enabled, can be used by anyone who holds them: disable them
   (`ALLOW_CI_TOKENS=false`) once OIDC works.
   *Future:* a reusable workflow in a separate, protected repository.
2. **Stateless sessions.** A session JWT stays valid until it expires (8 h) even after logout. A
   deny-list or short tokens with refresh would fix it.
3. **Quick-tunnel URL.** The demo URL changes on restart. Production would use a fixed domain behind TLS.
4. **Opt-in registry Semgrep packs** (`COMMITSHIELD_SEMGREP_REGISTRY`) are fetched at scan time; their SHA-256
   is recorded with each scan, but the content isn't pinned. By default only CommitShield's versioned rules run.
5. **Code snippets** (a few lines, masked) are stored for findings. Retention deletes them with their scans.
