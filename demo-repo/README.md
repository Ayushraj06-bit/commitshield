# demo-repo

A tiny Python + JavaScript app that CommitShield scans in demos. **Fake credentials only.**

- `app/`: clean baseline, including the CI workflow (`.github/workflows/commitshield.yml`) and `.semgrepignore`
- `vulnerable-demo/`: the files that change on the `vulnerable-demo` branch
  - `config.py`: FAKE hardcoded GitHub token (Gitleaks)
  - `requirements.txt` / `package-lock.json`: PyYAML 5.3.1 and lodash 4.17.15 (OSV-Scanner)
  - `app.py`: SQL string concatenation and `shell=True`; `server.js`: `eval` of input (Semgrep)
- `fixed/`: the same features with every issue fixed (parameterized SQL, no shell, no eval, token from env, patched deps)

```sh
python demo-repo/build_demo_repo.py ../commitshield-demo        # main + vulnerable-demo, CI tooling in .commitshield/
python demo-repo/build_demo_repo.py --fix ../commitshield-demo  # one fix commit on vulnerable-demo
```

Verified locally with the pinned scanners: `main` has 0 findings; `vulnerable-demo` has 3 Semgrep, 1 Gitleaks
and 2 vulnerable packages (BLOCK); after `--fix`, 0 findings (PASS).
Full GitHub walkthrough: [docs/github-app-setup.md](../docs/github-app-setup.md).
