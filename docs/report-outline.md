# Final report outline: CommitShield

*Risk-Aware Secure Code Integration & CI/CD Enforcement Platform*

Each section lists what to write and where the material already is in this repository. Suggested length for the
whole report: 45–60 pages plus appendices.

## Front matter
Title page, certificate, declaration, acknowledgements, table of contents, list of figures and tables,
abbreviations (SAST, SCA, CI/CD, CVSS, OSV, HMAC, JWT, OIDC, RBAC, STRIDE, SBOM).

## Abstract (≈250 words)
- **Problem:** security scanners produce fragmented, noisy output that isn't enforced before merge.
- **Approach:** pinned Semgrep, Gitleaks and OSV-Scanner in GitHub Actions; normalization and fingerprint dedup;
  a deterministic, versioned YAML policy engine; a GitHub Check Run as the merge gate; an explainable dashboard.
- **Results:** the end-to-end BLOCK → fix → PASS flow; 6/6 seeded issues found with no false positives on the
  demo corpus *(explicitly not a real-world accuracy claim)*; 37-case policy matrix; 265 backend and 16 frontend
  tests; ingestion around 10–100 ms. Numbers from `docs/evaluation.md`.
- **Key properties:** fail-closed, deterministic, explainable, audited.

## 1. Introduction
1.1 Background: DevSecOps, "shift left", pull-request based workflows.
1.2 Problem statement: three tools, three formats; alert fatigue; findings aren't enforced; secrets in history.
1.3 Motivation: incidents from leaked credentials and vulnerable dependencies (cite Meli et al.; Ohm et al.).
1.4 Scope: GitHub + Actions; Python/JavaScript demo; single organisation; no ML (by design).
1.5 Report organisation.

## 2. Objectives
Adapt the project brief into measurable objectives, each with its evidence:
1. Scan every PR with pinned SAST, secret and dependency scanners → `scanners/`, CI workflow.
2. Normalize and deduplicate into one schema → `backend/app/normalize/`, `test_normalize.py`.
3. Decide PASS/WARN/BLOCK with deterministic, versioned policies and plain-English reasons → `engine.py`, `test_engine.py`.
4. Enforce via a required GitHub check, failing closed → `checks.py`, `branch-protection.md`.
5. Explain and audit through a dashboard, reports and an append-only audit log → `frontend/`, `reports.py`.
6. Secure the platform itself → `security.md`, `threat-model.md`, `test_security.py`.

## 3. Literature survey
3.1 Static analysis in practice: adoption barriers and false positives (Johnson et al. 2013; Vassallo et al. 2020).
3.2 Secret leakage in repositories (Meli et al. 2019); detection by regex and entropy (Gitleaks).
3.3 Vulnerable dependencies and software composition analysis (Pashchenko et al. 2018); the OSV schema and database.
3.4 Supply-chain security frameworks: NIST SSDF (SP 800-218), SLSA; pinning and provenance.
3.5 Severity scoring: CVSS v3.1 qualitative bands, and why CommitShield's risk score is a transparent weighted sum rather than a claimed standard.
3.6 Policy-as-code and CI gating: branch protection, required checks; OPA-style approaches vs. our deterministic YAML engine.
3.7 **Gap:** existing tools report findings, but rarely combine multi-tool normalization, explainable deterministic
decisions, time-limited exceptions with approvals, and fail-closed enforcement in one auditable flow.
Add a comparison table: CommitShield vs. using each scanner directly vs. GitHub Advanced Security features, with
features (not performance) as rows.

## 4. System analysis and requirements
- Functional requirements (from the phase specs) and non-functional ones (security, determinism, performance, accessibility).
- Actors and roles: developer, reviewer, maintainer, admin, CI, the GitHub App.
- Use cases: open PR, view decision, request/approve an exception, edit policy, export report, audit.
- Hard rules as constraints (no ML, never execute repository code, redaction, pinning, least privilege, fail closed).

## 5. Architecture and design → `docs/architecture.md`
5.1 System architecture diagram (Mermaid).
5.2 PR sequence diagram (Mermaid).
5.3 Data model: ER diagram, database-enforced constraints.
5.4 Finding schema and fingerprinting (code vs. dependency fingerprints; why exact match only).
5.5 Policy engine: pipeline order, rule precedence, first-match semantics, exception scope, decision object → `policies/README.md`.
5.6 Security design: threat model (STRIDE table) → `docs/threat-model.md`.
5.7 UI/UX design: design system, motion principles, accessibility.

## 6. Implementation
6.1 Technology stack and why each was chosen.
6.2 Scanner runner and CI workflow (parallel jobs, caching, pinning, secret masking on the runner, commit-range secret scanning).
6.3 Adapters and normalization (severity mapping tables, redaction layers).
6.4 API: ingestion and idempotency, superseding incomplete scans, RBAC, audit, reports, notifications → `docs/api.md`.
6.5 GitHub App: webhook verification and replay protection, scoped installation tokens, check runs.
6.6 Frontend: data layer, pipeline visualizer, decision shield, policy editor with diff, exception workflow.
6.7 Selected code listings (short): fingerprint, `engine.run`, the HMAC check, the redaction merge.

## 7. Testing → `docs/evaluation.md`, `docs/security.md`
7.1 Strategy: unit, integration (real PostgreSQL), contract (CI script ↔ API), end-to-end (real scanners), UI component tests, accessibility audit.
7.2 Policy test matrix (37 cases): table of scenarios and expected outcomes.
7.3 Security tests: route authorization inventory, rate limits, headers, redaction everywhere, path traversal, option injection.
7.4 Reliability tests: scanner timeout, malformed output, missing artifacts, duplicate webhooks, retries, database down.
7.5 Accessibility: axe-core, WCAG 2.1 A/AA, 0 violations on 10 pages in both themes (`scripts/a11y_check.py`).
7.6 Bugs the tests caught during development (worth a short table, it shows the method works):
- VARCHAR(9) vs. `superseded`, caught by the migration drift test
- a YAML syntax error in the workflow, caught by actionlint
- the auth-inventory test silently checking nothing, caught by its sanity check
- a git-range regex rejecting hyphens, caught by the end-to-end run
- contrast failures, caught by axe

## 8. Results and discussion
- The end-to-end table (states, decisions, timings).
- Detection on the labelled corpus, with the explicit caveat.
- API latency table; scanner duration breakdown.
- Screenshots: overview, scan detail with "Why this decision", finding drawer, policy diff, exceptions, the GitHub check and annotations.
- Discussion: explainability vs. flexibility; the fail-closed trade-offs.

## 9. Limitations (be explicit)
From `docs/evaluation.md#limitations` and `docs/threat-model.md#accepted-risks-known-limitations`:
- a small, self-made corpus
- detection is bounded by the scanners
- opt-in registry rules are hashed per scan, not pinned
- tracking keys follow moved code, but editing the flagged line gives the finding a new identity
- whoever can change the default branch can change the scan workflow
- stateless sessions
- rate limits per client IP (a shared NAT is one client)
- single-organisation roles
- demo on a quick tunnel

## 10. Future work (roadmap)
1. A reusable workflow in a protected repo (OIDC uploads are done; this would also protect the workflow file).
2. SARIF import/export, so any SARIF scanner plugs in (Trivy, Checkov for IaC, CodeQL).
3. Finding identity that also survives edits to the flagged line (tracking keys already survive moves).
4. Repository-owned policies (`.commitshield.yml`) with maintainer approval.
5. Per-repository permissions derived from GitHub team membership.
6. A shared GitHub token cache and a job queue; horizontal API workers (rate limits are already shared).
7. SBOM generation and licence policy.
8. An independent benchmark evaluation (OWASP Benchmark, seeded-secret corpora, CVE-introducing commits).
9. Merge-queue support and scheduled re-scans of main when new advisories are published.
10. Session revocation (deny-list or short-lived tokens with refresh).

## 11. Conclusion
Restate the objectives against the evidence; summarise the contributions.

## References (IEEE style; verify every detail against the source before submitting)
1. B. Johnson, Y. Song, E. Murphy-Hill, and R. Bowdidge, "Why don't software developers use static analysis tools to find bugs?", *Proc. ICSE*, 2013.
2. C. Vassallo, S. Panichella, F. Palomba, S. Proksch, H. C. Gall, and A. Zaidman, "How developers engage with static analysis tools in different contexts", *Empirical Software Engineering*, vol. 25, 2020.
3. M. Meli, M. R. McNiece, and B. Reaves, "How bad can it git? Characterizing secret leakage in public GitHub repositories", *Proc. NDSS*, 2019.
4. I. Pashchenko, H. Plate, S. E. Ponta, A. Sabetta, and F. Massacci, "Vulnerable open source dependencies: Counting those that matter", *Proc. ESEM*, 2018.
5. M. Ohm, H. Plate, A. Sykosch, and M. Meier, "Backstabber's knife collection: A review of open source software supply chain attacks", *Proc. DIMVA*, 2020.
6. NIST, "Secure Software Development Framework (SSDF) Version 1.1", SP 800-218, 2022.
7. FIRST, "Common Vulnerability Scoring System v3.1: Specification Document".
8. OpenSSF, "Supply-chain Levels for Software Artifacts (SLSA)", slsa.dev.
9. OWASP, "OWASP Top 10: 2021" and "Application Security Verification Standard 4.0".
10. A. Shostack, *Threat Modeling: Designing for Security*. Wiley, 2014.
11. Semgrep documentation, semgrep.dev/docs; Gitleaks, github.com/gitleaks/gitleaks; OSV-Scanner and the OSV schema, google.github.io/osv-scanner, ossf.github.io/osv-schema.
12. GitHub Docs: "Checks API", "About protected branches / rulesets", "Validating webhook deliveries", "Security hardening for GitHub Actions".
13. W3C, "Web Content Accessibility Guidelines (WCAG) 2.1", 2018.

## Appendices
A. Setup guide (`docs/setup.md`) · B. API reference (`docs/api.md`) · C. Policy files and precedence
(`policies/`) · D. Full evaluation report · E. Demo script · F. Test inventory (pytest `--collect-only` output).
