"""GitHub Actions OIDC for CI uploads.

The CommitShield workflow runs on `pull_request_target`, so GitHub always runs the copy of the workflow that is
on the repository's DEFAULT branch, never the one in the pull request. Its OIDC token says exactly that:
`workflow_ref = owner/repo/.github/workflows/commitshield.yml@refs/heads/<default branch>`. Accepting only such
tokens means a pull request can't change how it is scanned or upload fake results, and no long-lived
secret exists that a collaborator could copy.
"""

import jwt

from app.config import settings

ISSUER = "https://token.actions.githubusercontent.com"
TRUSTED_EVENTS = {"pull_request_target", "push", "workflow_dispatch", "schedule"}

# PyJWKClient fetches GitHub's signing keys and caches them (refetching on an unknown key id).
_jwks = jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks", cache_keys=True, lifespan=3600, timeout=10)


class OIDCError(Exception):
    pass


def verify(token: str) -> dict:
    """Signature, issuer, audience and expiry checked; returns the claims."""
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not header.get("kid"):  # not a GitHub OIDC token: don't fetch keys
            raise jwt.InvalidTokenError("not an RS256 token with a key id")
        key = _jwks.get_signing_key_from_jwt(token)
        return jwt.decode(token, key.key, algorithms=["RS256"], audience=settings.oidc_audience, issuer=ISSUER,
                          options={"require": ["exp", "iat", "iss", "aud", "repository_id", "workflow_ref"]})
    except (jwt.PyJWTError, OSError) as exc:
        raise OIDCError(f"invalid GitHub OIDC token: {type(exc).__name__}") from None


def expected_workflow_ref(repository: str, default_branch: str) -> str:
    return f"{repository}/{settings.oidc_workflow_path}@refs/heads/{default_branch}"
