"""Minimal GitHub App client: app JWT -> repo-scoped installation token -> REST calls with retries."""

import json
import time
import urllib.error
import urllib.request
from datetime import datetime
from functools import cache
from pathlib import Path
from urllib.parse import quote

import jwt

from app.config import settings

RETRYABLE = {429, 500, 502, 503, 504}
ATTEMPTS = 3


class GitHubError(Exception):
    pass


def configured() -> bool:
    return bool(settings.github_app_id and settings.github_app_private_key_path)


def _send(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, object]:
    """The only network call in this module (tests replace it)."""
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        return exc.code, None


def request(method: str, path: str, token: str, body: dict | None = None, *, allow_404: bool = False):
    """Call the GitHub API. Retries network errors, 429 and 5xx with 1s/2s backoff; other errors raise at once."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "CommitShield"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    last = "no attempt"
    for attempt in range(ATTEMPTS):
        try:
            status, payload = _send(method, settings.github_api_url + path, headers, data)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            status, payload, last = None, None, f"network error: {exc}"
        else:
            if status < 400:
                return payload
            if status == 404 and allow_404:
                return None
            last = f"HTTP {status}"
            if status not in RETRYABLE:
                break
        if attempt < ATTEMPTS - 1:
            time.sleep(2**attempt)
    raise GitHubError(f"{method} {path.split('?')[0]} failed: {last}")


@cache
def _private_key() -> str:
    return Path(settings.github_app_private_key_path).read_text()


def app_jwt() -> str:
    now = int(time.time())
    try:
        # iat backdated 60s for clock drift; GitHub caps app JWTs at 10 minutes.
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": settings.github_app_id}, _private_key(),
                          algorithm="RS256")
    except (OSError, ValueError, jwt.PyJWTError) as exc:  # missing/unreadable file, not an RSA PEM key
        # A GitHubError like any other GitHub failure, so uploads still succeed and webhooks stay retryable.
        raise GitHubError(f"GitHub App private key is unusable ({type(exc).__name__}); "
                          "check GITHUB_APP_PRIVATE_KEY_PATH") from None


# ponytail: per-process token cache; move to Redis/DB if the API runs several workers that hammer GitHub.
_tokens: dict[tuple, tuple[str, float]] = {}
CHECKS_ONLY = {"checks": "write"}


def installation_token(installation_id: int, repository_id: int, permissions: dict | None = None) -> str:
    """Token limited to ONE repository and only the given permissions (default checks:write),
    cached until 5 minutes before expiry."""
    permissions = permissions or CHECKS_ONLY
    key = (installation_id, repository_id, tuple(sorted(permissions.items())))
    if (cached := _tokens.get(key)) and cached[1] - time.time() > 300:
        return cached[0]
    data = request("POST", f"/app/installations/{installation_id}/access_tokens", app_jwt(),
                   {"repository_ids": [repository_id], "permissions": permissions})
    expires = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00")).timestamp()
    _tokens[key] = (data["token"], expires)
    return data["token"]


def find_installation(full_name: str) -> int | None:
    data = request("GET", f"/repos/{full_name}/installation", app_jwt(), allow_404=True)
    return data["id"] if data else None


def latest_check_run(full_name: str, token: str, head_sha: str, name: str) -> dict | None:
    data = request("GET", f"/repos/{full_name}/commits/{head_sha}/check-runs?check_name={quote(name)}"
                          f"&app_id={quote(settings.github_app_id)}&filter=latest", token)
    runs = data["check_runs"] if data else []
    return runs[0] if runs else None


def create_check_run(full_name: str, token: str, fields: dict) -> dict:
    return request("POST", f"/repos/{full_name}/check-runs", token, fields)


def update_check_run(full_name: str, token: str, check_run_id: int, fields: dict) -> dict:
    return request("PATCH", f"/repos/{full_name}/check-runs/{check_run_id}", token, fields)
