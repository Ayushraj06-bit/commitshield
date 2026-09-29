# CommitShield demo script (7 minutes)

Two presenters: **A** drives GitHub, **B** drives the dashboard. Timings are targets; the CI run is the only
thing you can't speed up, so fill that wait with talking points (marked *while CI runs*).

## Before the demo (T–30 min)

- [ ] `docker compose up -d`, then `docker compose --profile tunnel up -d tunnel`; copy the tunnel URL.
- [ ] Update the GitHub App webhook URL and the demo repo's `COMMITSHIELD_API_URL` variable with the tunnel URL.
- [ ] `http://<tunnel>/api/health` shows ok; App → Advanced → Recent Deliveries shows a green ping (redeliver it).
- [ ] Build a **fresh** demo repo and push it (a PR from yesterday has stale history):
      `python demo-repo/build_demo_repo.py ../demo-live`, push `main` + `vulnerable-demo` to the demo GitHub repo.
- [ ] Warm the CI cache: open and close a throwaway PR once, so scanner installs come from cache (about 1 minute faster).
- [ ] The branch ruleset requires **CommitShield** (source: the App); you are signed in to the dashboard as a
      reviewer or maintainer; a second account (or teammate) is ready as the second approver.
- [ ] From a **developer** account, request an exception on the `shell=True` finding of the warm-up scan, so the
      Exceptions page has a pending two-approver request to approve live.
- [ ] Tabs open: demo repo on GitHub · dashboard Overview · dashboard Exceptions · `docs/architecture.md` diagram.
- [ ] **Fallback** if GitHub or the tunnel fails: dashboard with `?mock`, plus `python scripts/e2e.py` in a
      terminal (the same BLOCK → fix → PASS flow against the local API with real scanners).

## The demo

### 0:00 to 0:40: The problem (B)

> "Security scanners already exist. The problem is that their output is noisy, lives in three formats, and
> nobody is forced to act on it before merging. CommitShield turns three scanners into **one explainable,
> enforceable decision** on every pull request."

Show the architecture diagram for 10 seconds: Actions scans → API normalizes and decides → GitHub check blocks the merge.

### 0:40 to 1:30: Open a vulnerable PR (A)

- In the demo repo, open a PR **`vulnerable-demo` → `main`**.
- Point at the merge box straight away: **CommitShield: queued**, and merge is blocked already.
  > "The check exists before any scan finishes. If CI never reports, the PR can never merge: fail closed."
- Name the seeded problems in one breath: a fake GitHub token, SQL built by string concatenation,
  `shell=True`, `eval` of user input, and old PyYAML and lodash.

### 1:30 to 2:30: The three scanners in Actions (A)

- Open **Actions → CommitShield CI**. Three **parallel** jobs: `scan (semgrep)`, `scan (gitleaks)`, `scan (osv-scanner)`, then `decide`.
- Open one scan job: *"Pinned versions, binaries SHA-256 verified, cached, read-only token. The runner masks the secret before anything leaves it."*
- *While CI runs:* explain that Gitleaks scans **every commit in the PR**, not just the final files.

### 2:30 to 3:20: The BLOCK check (A)

- Back on the PR: **CommitShield ✗ failure**. Open the check:
  - `BLOCK (decided by secret)`, the severity count table, the matched policy rules, the top 5 findings (the token shows as `ghp_****`).
- **Files changed** tab: the inline annotations on `app.py:20`, `app.py:25` and `server.js:12`.
- **Conversation** tab: the one CommitShield comment (no finding text in it by design).

### 3:20 to 4:40: Why this decision, in the dashboard (B)

- Click **Open scan in the CommitShield dashboard** (the check's details link).
- The **pipeline** replays: three lanes, Normalize, Policy, then the **BLOCK shield** shakes once.
- **Why this decision**: *"Every reason names its rule, the findings it covers and why, in plain English. The same
  input always gives the same output; there's no ML. The risk score is our own weighted sum, and its arithmetic is shown."*
- Click **Show 1 finding** under *Committed secret*, then click the row: the drawer shows the **masked snippet**,
  the rule link and the remediation (*revoke, rotate, remove from history*).
- Click **Download PDF**: the report has the decision, reasons, counts, policy version and tool versions, with secrets redacted.

### 4:40 to 5:50: Fix it (A, with B talking)

```sh
python demo-repo/build_demo_repo.py --fix ../demo-live
cd ../demo-live && git push --force-with-lease
```

> "Deleting the token in a new commit isn't enough: it's still in history, and Gitleaks would still block.
> The fix rewrites the branch."

*While CI runs* (B, about 60 to 90 s):
- **Exceptions** page: a pending request for the `shell=True` finding. It's **high**, so it needs **two**
  approvers. Click **Approve** (the animation shows 1/2), and note the requester can't approve their own request.
- **Policy** → **Compare**: strict vs. permissive side by side. *"Policies are versioned and hashed, and every decision
  records which version judged it."*

### 5:50 to 6:30: PASS (A)

- PR: the check goes **queued → ✓ success**, the CommitShield comment is edited to *resolved*, and the **Merge** button is enabled.
- Dashboard: the new scan shows the **PASS** shield (outline draws, then the check).

### 6:30 to 7:00: History and audit (B)

- **Repository** page: the vertical timeline shows BLOCK → PASS for the same PR.
- **Audit log**: `scan.ingested`, `check_run.published`, `exception.approved`, `policy.updated`, each with an actor and a time.
  The database refuses edits and deletes on this table.
- Close: *"Deterministic, explainable, fail-closed, and every action audited. Its limits are in our
  evaluation: the detection quality is the scanners', not ours, and our demo corpus is small."*

## If something goes wrong

| Problem | Say / do |
|---|---|
| Check stuck on *queued* | *"This is fail-closed working."* Then open the `decide` job log (usually the tunnel URL changed). |
| Actions slow | Keep talking through the dashboard; the scan detail page shows the previous run. |
| Tunnel or GitHub down | Switch to `?mock` and run `python scripts/e2e.py` live. |
