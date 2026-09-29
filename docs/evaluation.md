# CommitShield evaluation report

Generated 2026-09-29 22:36 UTC by `scripts/evaluate.py` on Windows 10, 20 CPUs, Docker scanners, API at http://127.0.0.1:8000.

## End-to-end: PR with seeded issues → BLOCK → fix → PASS

**Result: PASSED** in 20 s wall time (3 full scan + upload cycles).

| State | Event | Decision | Decisive rule | Risk | Scan time (s) | Ingestion (ms) |
|---|---|---|---|---|---|---|
| main | push | **PASS** | - | 0 | 5.9 | 100 |
| vulnerable-demo | PR | **BLOCK** | secret | 49 | 6.8 | 23 |
| fixed | PR | **PASS** | - | 0 | 6.2 | 11 |

Per-scanner time (s): main: semgrep 3.6, gitleaks 0.4, osv-scanner 1.8; vulnerable-demo: semgrep 3.7, gitleaks 0.9, osv-scanner 2.2; fixed: semgrep 3.6, gitleaks 0.6, osv-scanner 2.0

Scan time is the three scanners run one after another in Docker on this machine (CI runs them in
parallel jobs, each also paying install/checkout time). Ingestion = the upload POST round trip:
validation, normalization, dedup, policy evaluation and database writes.

## Detection on the labelled demo corpus

Labels: `demo-repo/labels.json`: 4 seeded code issues + 2 vulnerable packages in `vulnerable-demo`;
`main` and `fixed` must be clean.

| State | TP | FP | FN | Dependency advisories reported | Notes |
|---|---|---|---|---|---|
| main | 0 | 0 | 0 | 0 |  |
| vulnerable-demo | 6 | 0 | 0 | 5 |  |
| fixed | 0 | 0 | 0 | 0 |  |

On this corpus: precision 100%, recall 100% (6 TP, 0 FP, 0 FN).

> These numbers only say the pipeline finds the issues it was built to demonstrate. The corpus is tiny
> and was written by us, and one Semgrep rule set (`scanners/semgrep/commitshield.yml`) was written for
> it. They are **not** a measure of real-world detection accuracy.

## API response times

30 sequential requests each, authenticated, local Docker, warm cache.

| Endpoint | p50 (ms) | p95 (ms) |
|---|---|---|
| `/api/health` | 14.5 | 25.9 |
| `/api/dashboard/summary` | 30.4 | 35.0 |
| `/api/repositories` | 8.0 | 31.7 |
| `/api/scans/8` | 24.7 | 32.0 |
| `/api/scans/8/findings` | 29.6 | 31.7 |
| `/api/scans/8/decision` | 16.5 | 30.7 |

## Tests

- Policy test matrix: `37 passed, 8 deselected in 0.28s`
- Full backend suite: `265 passed in 6.99s`
- Frontend (Vitest + React Testing Library): `Tests  16 passed (16)`

## Tool versions and corpus size

| Scanner | Version |
|---|---|
| semgrep | 1.177.0 |
| gitleaks | 8.30.1 |
| osv-scanner | 2.6.0 |

Demo repository (vulnerable state, excluding `.git` and `.commitshield`): 10 files, 204 lines, 7,450 bytes; the PR has 1 commit(s).

## Limitations

- **Detection quality** depends entirely on the three scanners and their rule sets. CommitShield adds
  normalization, dedup and policy; it does not improve what the scanners can see.
- **Tiny, self-made corpus.** Six labelled issues can't estimate false-positive or false-negative rates
  on real code. A real evaluation would need an independent labelled benchmark (e.g. OWASP Benchmark,
  seeded-secret corpora, historical CVE-introducing commits).
- **Registry Semgrep packs** are fetched at scan time, so their results can drift between runs.
- **Advisory data changes daily**: OSV results for the same lockfile grow over time, which is why
  dependencies are labelled per package, not per advisory.
- **Timings are from one developer laptop**, over Docker Desktop, sequentially; they are indicative only.
- See `docs/threat-model.md` for the security limitations (write access to scanned repos, stateless sessions).
