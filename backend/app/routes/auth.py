"""GitHub OAuth login -> CommitShield session JWT (HttpOnly cookie)."""

import json
import secrets
import urllib.error
import urllib.request
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Cookie, HTTPException, Query, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.audit import audit
from app.auth import SESSION_COOKIE, CurrentUser, issue_session, set_session_cookie
from app.config import settings
from app.db import DB
from app.models import User
from app.schemas import UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])

STATE_COOKIE = "cs_oauth_state"


def fetch_github_user(code: str) -> dict:
    """Exchange the OAuth code and return GitHub's /user profile. The GitHub token is used once, never stored."""
    token_request = urllib.request.Request(
        "https://github.com/login/oauth/access_token",
        data=urlencode({
            "client_id": settings.github_client_id,
            "client_secret": settings.github_client_secret.get_secret_value(),
            "code": code,
            "redirect_uri": settings.github_oauth_redirect_url,
        }).encode(),
        headers={"Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(token_request, timeout=10) as r:
            access_token = json.load(r).get("access_token")
        if not access_token:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "GitHub rejected the login code")
        user_request = urllib.request.Request("https://api.github.com/user", headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "CommitShield",
        })
        with urllib.request.urlopen(user_request, timeout=10) as r:
            profile = json.load(r)
        if not isinstance(profile.get("id"), int) or not profile.get("login"):
            raise ValueError("unexpected GitHub profile")
        return profile
    except (urllib.error.URLError, ValueError):
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Could not reach GitHub") from None


@router.get("/github/login", status_code=status.HTTP_302_FOUND)
def github_login():
    """Redirects to GitHub. Only public profile data is requested (no OAuth scopes)."""
    if not settings.github_client_id:  # back to the login page, which explains how to configure it
        return RedirectResponse(f"{settings.frontend_url}/login?error=oauth_not_configured", status.HTTP_302_FOUND)
    state = secrets.token_urlsafe(32)
    query = urlencode({"client_id": settings.github_client_id,
                       "redirect_uri": settings.github_oauth_redirect_url, "state": state})
    response = RedirectResponse(f"https://github.com/login/oauth/authorize?{query}", status.HTTP_302_FOUND)
    response.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True, secure=True, samesite="lax",
                        path="/api/auth")
    return response


@router.get("/github/callback", status_code=status.HTTP_302_FOUND)
def github_callback(
    db: DB,
    code: Annotated[str, Query(max_length=200)],
    state: Annotated[str, Query(max_length=200)],
    expected_state: Annotated[str | None, Cookie(alias=STATE_COOKIE)] = None,
):
    if not expected_state or not secrets.compare_digest(state, expected_state):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "OAuth state mismatch; start the login again")
    profile = fetch_github_user(code)
    user = db.scalar(select(User).where(User.github_user_id == profile["id"]))
    created = user is None
    if created:  # new users start with the least privilege; an admin promotes them
        user = User(github_user_id=profile["id"], name=str(profile["login"])[:255], role="developer")
        db.add(user)
        db.flush()
    audit(db, user.id, "auth.login", "user", user.id, login=profile["login"], created=created)
    db.commit()
    response = RedirectResponse(settings.frontend_url, status.HTTP_302_FOUND)
    set_session_cookie(response, issue_session(user.id))
    response.delete_cookie(STATE_COOKIE, path="/api/auth")
    return response


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(user: CurrentUser, db: DB, response: Response):
    audit(db, user.id, "auth.logout", "user", user.id)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
