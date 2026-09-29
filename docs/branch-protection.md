# Require the CommitShield check on `main`

Once this is set up, a pull request into `main` cannot merge until the **CommitShield** check run (posted by
the CommitShield GitHub App) is green. That check is **queued** as soon as a PR opens, so the PR stays
blocked until CI has uploaded scan results and CommitShield has decided (fail closed).

| Decision | Check conclusion | Can merge? |
|---|---|---|
| PASS | success | yes |
| WARN | neutral | yes (GitHub treats neutral as passing) |
| BLOCK | failure | **no** |
| no results yet / CI failed | queued | **no** |

## Before you start

- The GitHub App is installed on the repository ([github-app-setup.md](github-app-setup.md)).
- The check has run **at least once** on a PR in this repository. GitHub only offers checks it has already seen.
- You are an admin of the repository.

## Option A: Ruleset (recommended)

1. Repository → **Settings** → **Rules** → **Rulesets** → **New ruleset** → **New branch ruleset**.
2. **Ruleset name:** `Protect main`. **Enforcement status:** `Active`.
3. **Bypass list:** leave empty, so admins can't skip the check either.
4. **Target branches** → **Add target** → **Include default branch** (or **Include by pattern** → `main`).
5. Under **Branch rules**, tick:
   - **Restrict deletions**
   - **Require a pull request before merging** (Required approvals: `1` for a team, `0` for a solo demo)
   - **Require status checks to pass**
     - Tick **Require branches to be up to date before merging**
     - **Add checks** → type `CommitShield` → pick the entry whose source is your **CommitShield GitHub App**
       (not a check named `CommitShield CI / ...`)
   - **Block force pushes**
6. **Create**.

## Option B: Classic branch protection rule

1. Repository → **Settings** → **Branches** → **Add classic branch protection rule**.
2. **Branch name pattern:** `main`.
3. Tick **Require a pull request before merging**.
4. Tick **Require status checks to pass before merging**:
   - Tick **Require branches to be up to date before merging**
   - Search `CommitShield`, select it, then set its source to the **CommitShield** GitHub App
     (click the check's settings and pick the app, not "any source")
5. Tick **Do not allow bypassing the above settings**.
6. **Create**.

## Pin the source to the App

Anyone who can push a workflow could create a status or check named "CommitShield". Selecting the App as
the **source** means only the CommitShield App's check run counts. Always pin the source.

## Verify

1. Open a PR from `vulnerable-demo` into `main`. The merge box shows **CommitShield: queued**, then
   **failure**, and the **Merge** button is disabled ("Required statuses must pass").
2. Push the fix (`python demo-repo/build_demo_repo.py --fix <repo>`, then `git push --force-with-lease`). The check turns
   **success** and **Merge** is enabled.
3. Stop the tunnel and push another commit. The check stays **queued** and the PR stays blocked. That is fail-closed working as intended.

## Optional: also require the CI workflow

You can add `CommitShield CI / decide` as a second required check. It is not needed for security,
because the App's check already covers it. It does make CI failures more visible in the merge box.
