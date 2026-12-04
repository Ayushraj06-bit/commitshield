# GitHub App setup checklist

CommitShield posts its decision as a check run named **CommitShield** through a GitHub App.
Work through the sections in order; each box is one action.

## 0. Give GitHub a URL that reaches your API

GitHub must reach the API for webhooks, and CI must reach it for uploads.

- [ ] `docker compose up -d`
- [ ] `docker compose --profile tunnel up -d tunnel`
- [ ] `docker compose logs tunnel | grep trycloudflare.com` and copy the `https://<random>.trycloudflare.com` URL. Below it is called `API_URL`.
- [ ] Check it: open `API_URL/api/health` in a browser. It should show `{"status":"ok",...}`.

The quick-tunnel URL changes every time the tunnel restarts. When it does, update the App's webhook URL (step 2) and the repository variable (step 6).

## 1. Create the App

GitHub → your avatar → **Settings** → **Developer settings** → **GitHub Apps** → **New GitHub App**.

- [ ] **GitHub App name:** `CommitShield-<your-name>`. Names are global; the check run is still called "CommitShield".
- [ ] **Homepage URL:** `http://localhost:5173`
- [ ] **Callback URL:** leave empty. (Optional: to reuse this App for dashboard login, add `http://localhost:5173/api/auth/github/callback` and put the App's Client ID/secret into `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`.)
- [ ] **Request user authorization (OAuth) during installation:** unchecked
- [ ] **Webhook → Active:** checked

## 2. Webhook

- [ ] **Webhook URL:** `API_URL/api/webhooks/github`
- [ ] **Webhook secret:** generate one and paste it here:
  `python -c "import secrets; print(secrets.token_urlsafe(32))"`
- [ ] Put the same value in `.env` as `GITHUB_WEBHOOK_SECRET=...`
- [ ] **SSL verification:** enabled (the tunnel serves valid HTTPS)

## 3. Permissions (least privilege: exactly these, nothing else)

Repository permissions:

| Permission | Access | Why |
|---|---|---|
| **Checks** | Read and write | Create and complete the CommitShield check run |
| **Pull requests** | Read and write | Receive `pull_request` events (to queue the check when a PR opens) and post/update the BLOCK comment |
| **Metadata** | Read-only | Mandatory for every App (GitHub selects it automatically) |

- [ ] Every other repository permission: **No access**
- [ ] Organization permissions: all **No access**
- [ ] Account permissions: all **No access**

Code is never read by the App: scanning happens in GitHub Actions, and the App only writes check runs and
one PR comment. Installation tokens are narrowed per call to one repository and only the permissions that call
needs (`checks: write`, plus `pull_requests: write` for the comment). Set `PR_COMMENTS=false` in `.env`, and
keep Pull requests at Read-only, if you don't want comments.

## 4. Events and installation scope

- [ ] **Subscribe to events:** tick **Pull request** only. Installation events are always delivered.
- [ ] **Where can this GitHub App be installed?** **Only on this account**
- [ ] Click **Create GitHub App**

## 5. Keys and IDs into `.env`

- [ ] On the App page, copy the **App ID** → `.env`: `GITHUB_APP_ID=123456`
- [ ] **Private keys** → **Generate a private key**. A `.pem` file downloads.
- [ ] Move it to `backend/github-app.pem` (gitignored and dockerignored; mounted at `/app/github-app.pem`)
- [ ] `.env`: `GITHUB_APP_PRIVATE_KEY_PATH=/app/github-app.pem`
- [ ] `docker compose up -d` so the backend picks up the new settings
- [ ] Check the webhook: App page → **Advanced** → **Recent Deliveries**. The `ping` delivery should show a green tick after you **Redeliver** it.

## 5b. Optional: Slack

- [ ] Slack → create an app → **Incoming Webhooks** → add one to a channel and copy the `https://hooks.slack.com/...` URL
- [ ] `.env`: `SLACK_NOTIFICATIONS=true` and `SLACK_WEBHOOK_URL=https://hooks.slack.com/...`
  CommitShield sends only the repository, PR, decision, rule names, counts and a dashboard link; never finding text.

## 6. Demo repository

- [ ] `python demo-repo/build_demo_repo.py ../commitshield-demo`
- [ ] Create an **empty** GitHub repo (for example `commitshield-demo`), then push both branches:
  ```sh
  cd ../commitshield-demo
  git remote add origin https://github.com/<you>/commitshield-demo.git
  git push -u origin main vulnerable-demo
  ```
  If GitHub push protection flags `config.py`, choose "It's used in tests". The token is fake.
- [ ] App page → **Install App** → your account → **Only select repositories** → `commitshield-demo` → **Install**.
  The `installation` webhook registers the repository in CommitShield automatically.
- [ ] Demo repo → **Settings** → **Secrets and variables** → **Actions** → **Variables** →
  `COMMITSHIELD_API_URL` = `API_URL` (no trailing slash). **No secret is needed:** the `decide` job proves where
  it runs with a short-lived GitHub OIDC token, and the API accepts only tokens from
  `.github/workflows/commitshield.yml` on the repository's default branch. (A `cst_...` CI token from
  `python -m app.cli ci-token` still works for local tools; set `ALLOW_CI_TOKENS=false` to refuse them.)
- [ ] Demo repo → **Settings** → **Actions** → **General** → Workflow permissions: **Read repository contents** (the workflow asks for nothing more)
- [ ] Edit `.github/CODEOWNERS` in the demo repo, replacing `@your-github-handle` with yours, and enable "Require review from Code Owners" in the ruleset

## 7. Run the demo

- [ ] Open a PR: base `main`, compare `vulnerable-demo`.
  The **CommitShield** check appears as *queued*. After the `CommitShield CI` workflow finishes, it turns **red (failure)** with the BLOCK summary.
- [ ] Require the check on `main`: [branch-protection.md](branch-protection.md). The check must have run once to appear in the list.
- [ ] Fix the issues and push:
  ```sh
  python demo-repo/build_demo_repo.py --fix ../commitshield-demo
  cd ../commitshield-demo && git push --force-with-lease
  ```
  `--fix` rewrites the branch as one clean commit. Gitleaks scans every commit in the PR, so simply deleting
  the token in a new commit would (correctly) stay blocked, because the secret would still be in history.
  The new head gets a queued check, then **green (success)**, the BLOCK comment is edited to "resolved", and
  the PR becomes mergeable.

## Troubleshooting

| Symptom | Cause |
|---|---|
| Check stays *queued* | The `decide` job failed. Read its log: wrong `COMMITSHIELD_API_URL` or tunnel down; `403 Repository is not registered` = install the App on the repo first; `403 Uploads must come from ...` = the workflow isn't `.github/workflows/commitshield.yml` on the default branch. Fork PRs work too (`pull_request_target` + OIDC needs no secret). |
| No check at all | App not installed on the repo, webhook failing (see Recent Deliveries), or `GITHUB_APP_*` not set. The upload response's `check_run` field says which. |
| No `CommitShield CI` run at all on a brand-new repo | GitHub may not hook up a workflow that arrived in the repository's first push to `pull_request_target`. Push any commit to `main` once, then close and reopen the PR. |
| Webhook shows 401 | `GITHUB_WEBHOOK_SECRET` differs from the App's webhook secret. |
| Webhook shows 502 | A GitHub API call failed. Click **Redeliver**; failed deliveries are retried, successful ones are ignored as duplicates. |
| Check red but job log says PASS | A newer commit exists; checks attach to the PR's head commit. |
