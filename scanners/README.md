# scanners

CI tooling. `demo-repo/build_demo_repo.py` copies it into a scanned repository as `.commitshield/`.

| File | Purpose |
|---|---|
| `run_scanners.py` | Runs the pinned scanners and writes `<tool>.json` plus `manifest.json` (version, source, exit code, ok/failed). It masks Gitleaks secrets and makes OSV paths repo-relative before writing. |
| `upload.py` | Final CI job: merges the per-scanner outputs, uploads to `POST /api/scans/results` (with retries; safe because uploads are idempotent), writes the job summary, and fails on BLOCK. |
| `semgrep/commitshield.yml` | CommitShield's own Semgrep rules, versioned with the repo |
| `semgrep-pin.txt` | Semgrep and all its dependencies, pinned with hashes for `pip --require-hashes` in CI (regeneration command in the file). Not named `requirements*.txt`, so OSV-Scanner doesn't judge CI tooling as an app dependency. |
| `samples/` | Real scanner output from the demo branches, used as backend test fixtures |

```sh
python scanners/run_scanners.py <target> <out> [tool ...]            # local: digest-pinned Docker images
python scanners/run_scanners.py --install gitleaks ~/.commitshield/bin
python scanners/run_scanners.py --native <target> <out> [tool ...]   # CI: installed binaries
```

| Scanner | Version | Docker (local) | Native (CI) |
|---|---|---|---|
| Semgrep | 1.177.0 | image by digest | `pip install semgrep==1.177.0` (pip cache) |
| Gitleaks | 8.30.1 | image by digest | release tarball, SHA-256 verified, cached |
| OSV-Scanner | 2.6.0 | image by digest | release binary, SHA-256 verified, cached |

Native runs refuse to scan if the installed binary doesn't report the pinned version.
To upgrade a scanner, change the tag, digest, release SHA-256 and `semgrep-pin.txt` together, then refresh `samples/`.

`samples/` were captured before runner-side masking existed. They still contain the demo repo's FAKE
token raw, which lets the backend tests prove the API masks secrets on its own.
