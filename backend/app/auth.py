"""Session JWTs, role checks and per-repository CI tokens."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Response, status
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select

from app.config import settings
from app.db import DB
from app.models import Repository, User

SESSION_COOKIE = "cs_session"
ISSUER = "commitshield"
ROLE_RANK = {"developer": 0, "reviewer": 1, "maintainer": 2, "admin": 3}
CI_TOKEN_PREFIX = "cst_"

_bearer = HTTPBearer(auto_error=False, description="Session JWT, or a CI token (cst_...) for uploads")
_cookie = APIKeyCookie(name=SESSION_COOKIE, auto_error=False)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


def issue_session(user_id: int) -> str:
    now = datetime.now(UTC)
    claims = {"sub": str(user_id), "iss": ISSUER, "iat": now, "exp": now + timedelta(minutes=settings.session_minutes)}
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm="HS256")


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=settings.session_minutes * 60,
                        httponly=True, secure=True, samesite="lax", path="/")


def current_user(
    db: DB,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    cookie: Annotated[str | None, Depends(_cookie)],
) -> User:
    token = bearer.credentials if bearer else cookie
    if not token:
        raise _unauthorized("Not signed in")
    try:
        claims = jwt.decode(token, settings.jwt_secret.get_secret_value(), algorithms=["HS256"],
                            issuer=ISSUER, options={"require": ["exp", "iat", "sub", "iss"]})
        user = db.get(User, int(claims["sub"]))
    except (jwt.PyJWTError, ValueError):
        raise _unauthorized("Invalid or expired session") from None
    if user is None:
        raise _unauthorized("Invalid or expired session")
    return user  # role is read from the DB on every request, so role changes apply immediately


def require_role(minimum: str):
    def check(user: Annotated[User, Depends(current_user)]) -> User:
        if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires {minimum} role or higher")
        return user

    return check


CurrentUser = Annotated[User, Depends(current_user)]
Reviewer = Annotated[User, Depends(require_role("reviewer"))]
Maintainer = Annotated[User, Depends(require_role("maintainer"))]
Admin = Annotated[User, Depends(require_role("admin"))]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_ci_token() -> tuple[str, str]:
    """Returns (plaintext shown once, sha256 stored)."""
    token = CI_TOKEN_PREFIX + secrets.token_urlsafe(32)
    return token, hash_token(token)


def ci_repository(db: DB, bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]) -> Repository:
    if bearer is None or not bearer.credentials.startswith(CI_TOKEN_PREFIX):
        raise _unauthorized("CI token required")
    repo = db.scalar(select(Repository).where(Repository.ci_token_hash == hash_token(bearer.credentials)))
    if repo is None:
        raise _unauthorized("Unknown CI token")
    return repo


CIRepository = Annotated[Repository, Depends(ci_repository)]
