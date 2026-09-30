# CommitShield security review

A review of CommitShield itself. Each item lists what was checked, what was changed, and the automated test that
keeps it true. Threats and accepted risks are in [threat-model.md](threat-model.md).

| Area | Status | How | Evidence (tests) |
|---|---|---|---|
| Redaction: logs | ✅ | A logging filter redacts every record, including arguments, uvicorn access logs and tracebacks | `test_redact.py`, `test_security.py::test_secret_never_reaches_logs_db_reports_or_api` |
| Redaction: database | ✅ | Masked on the CI runner, again in the adapters, and in model validators (messages, remediation, snippets); audit metadata redacted recursively | `test_ingest.py::test_raw_secret_is_never_stored` |
| Redaction: reports | ✅ | JSON/CSV/PDF built from redacted data and redacted again on output | `test_workflows.py::test_reports_in_json_csv_and_pdf_with_secrets_redacted` |
| Redaction: UI / API / GitHub | ✅ | API only ever returns stored (masked) text; check runs re-redact; PR comments and Slack carry no finding text at all | `test_github.py`, `test_workflows.py::test_block_posts_one_pr_comment...` |
| Payload limits | ✅ | 25 MB request body limit enforced while streaming (chunked uploads too); 64 KB policy limit; per-scanner output limit; snippet ≤12 lines × 300 chars; context files >2 MB skipped | `test_ingest.py::test_upload_size_limit`, `test_normalize.py::test_payload_size_limit` |
| Input validation | ✅ | Pydantic models with `extra="forbid"` and length limits; 422 responses never echo input; YAML aliases rejected | `test_ingest.py::test_invalid_envelope_rejected_without_echoing_input`, `test_engine.py::test_yaml_aliases_rejected` |
| Path traversal | ✅ **fixed in this review** | The runner read snippet files at `root / path`; a malicious repo could commit a symlink to runner files and exfiltrate them as a "snippet". Paths are now resolved and must stay inside the checkout | `test_security.py::test_runner_never_reads_outside_the_checkout` |
| Command / option injection | ✅ **fixed in this review** | No shell anywhere (list arguments only). The Gitleaks `--log-opts` range is split into git arguments, so it is now validated (`BASE..HEAD`, no leading `-`) | `test_security.py::test_runner_rejects_suspicious_git_ranges`, `test_runner_never_uses_a_shell` |
| SQL injection | ✅ | SQLAlchemy expressions only; `LIKE` prefixes use `autoescape` | code review |
| Spreadsheet (CSV) injection | ✅ | Cells starting with `= + - @` are prefixed with `'` | `test_workflows.py::test_csv_neutralises_formula_injection` |
| Rate limiting | ✅ **added** | Per-IP fixed windows: sign-in 20/min, uploads 120/min, webhooks 300/min, other API 600/min; 429 with `Retry-After`. Proxy headers are trusted only when `TRUST_PROXY_HEADERS=true` | `test_security.py::test_rate_limit_*` |
| Secure headers | ✅ **added** | `nosniff`, `X-Frame-Options: DENY`, strict CSP (`default-src 'none'; frame-ancestors 'none'`) on API responses, `Referrer-Policy: no-referrer`, Permissions-Policy, COOP, `Cache-Control: no-store` on `/api`, HSTS over HTTPS | `test_security.py::test_security_headers_on_api_responses`, `test_hsts_...` |
| AuthN on every route | ✅ | An automated inventory (from the OpenAPI spec) calls **every** API operation without credentials and expects 401, except a reviewed allow-list (health, OAuth start/callback, HMAC webhook, CI-token upload) | `test_security.py::test_every_non_public_route_requires_a_session` (31 routes) |
| Role checks | ✅ | Each sensitive route is called with every lower role and must return 403 | `test_security.py::test_sensitive_routes_reject_lower_roles` (13 routes) |
| Sessions | ✅ | HS256 JWT, 8 h, HttpOnly + Secure + SameSite=Lax cookie; role re-read from the DB on each request; OAuth `state` compared in constant time | `test_api.py` |
| Webhooks | ✅ | HMAC-SHA256 over the raw body, constant-time compare, refused when unconfigured; delivery-ID and body-hash replay protection | `test_github.py` |
| Secrets at rest | ✅ | CI tokens stored as SHA-256 only; App key file gitignored and dockerignored; installation tokens scoped per call | `test_github.py::test_installation_token_is_repo_scoped...` |
| Audit | ✅ | Every write is audited; a database trigger makes `audit_events` append-only | `test_schema.py::test_audit_events_are_append_only` |
| Data retention | ✅ **job added** | The `retention` Compose service applies each repository's retention daily (latest scan always kept, audit never purged); also `python -m app.cli purge` and an admin endpoint | `test_workflows.py::test_retention_settings_and_purge_keep_latest_and_audit` |
| Dependencies | ✅ | Every Python and npm dependency is pinned exactly (test tools only in `requirements-dev.txt`, not in the production image); Semgrep hash-locked; CI actions and scanner images/binaries pinned by SHA/digest | `requirements.txt`, `requirements-dev.txt`, `semgrep-pin.txt`, `package-lock.json`, workflows |

## HTTPS and production configuration notes

The local stack binds every port to `127.0.0.1` and serves plain HTTP; the demo tunnel adds HTTPS in front. For a
real deployment:

1. **Terminate TLS in a reverse proxy** (Caddy, nginx, a cloud load balancer) in front of the API and the built
   frontend. Serve both from one origin (`/` = `frontend/dist`, `/api` → backend) so the session cookie stays
   first-party.
2. Set `TRUST_PROXY_HEADERS=true` **only** when that proxy is the sole way in. Rate limits then use the real
   client IP, and HSTS is sent when `X-Forwarded-Proto: https`.
3. Set `FRONTEND_URL`, `GITHUB_OAUTH_REDIRECT_URL` and `CORS_ORIGINS` to the HTTPS origin. The session cookie is
   already `Secure`.
4. Serve the frontend with its own headers, e.g. nginx:
   ```nginx
   add_header Content-Security-Policy "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'" always;
   add_header X-Content-Type-Options nosniff always;
   add_header Referrer-Policy no-referrer always;
   add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
   ```
   (`'unsafe-inline'` styles: Framer Motion and Recharts set inline `style` attributes.)
5. Generate a fresh `JWT_SECRET` (≥48 random bytes) and a webhook secret per environment; rotate CI tokens from
   Settings when people leave.
6. Keep PostgreSQL off the public network (the Compose file binds it to localhost); use a managed database with
   TLS and backups in production.
7. Run a single API worker, or move the rate-limit buckets and the installation-token cache to Redis. Both are
   in-memory per process (marked `ponytail:` in code).

## Limitations of this review

- It is a self-review by the authors, with automated tests, not an independent penetration test.
- Rate limiting is per client IP (counters shared by all workers in PostgreSQL); it slows brute force but is not
  DDoS protection, and clients behind one NAT share a budget.
- The remaining accepted risks (write access to the default branch, stateless sessions, opt-in registry Semgrep
  packs) are described in [threat-model.md](threat-model.md#accepted-risks-known-limitations).
