import logging
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.logging_setup import setup_logging
from app.security import RateLimitMiddleware, SecurityHeadersMiddleware
from app.routes import auth, dashboard, exceptions, repositories, scans, system, users, webhooks

setup_logging(settings.log_level)
log = logging.getLogger("commitshield")

app = FastAPI(
    title="CommitShield API",
    version="0.8.0",
    description=(
        "Risk-aware secure code integration. CI uploads raw Semgrep, Gitleaks and OSV-Scanner output; "
        "the API normalizes it, applies the repository policy and returns PASS / WARN / BLOCK with reasons.\n\n"
        "Auth: dashboard users sign in with GitHub (session cookie, or `Authorization: Bearer <session JWT>`). "
        "CI uploads authenticate with a GitHub OIDC token from the repository's CommitShield workflow on its "
        "default branch (or, for local tools, a per-repository `Bearer cst_...` token)."
    ),
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


class BodySizeLimit:
    """Reject request bodies over MAX_UPLOAD_BYTES before they are fully read (also covers chunked uploads)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = settings.max_upload_bytes
        too_large = JSONResponse({"detail": f"Request body exceeds {limit} bytes"}, status.HTTP_413_CONTENT_TOO_LARGE)
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if not declared.isdigit() or int(declared) > limit:
            return await too_large(scope, receive, send)
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"Request body exceeds {limit} bytes")
            return message

        await self.app(scope, limited_receive, send)


app.add_middleware(BodySizeLimit)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)  # outermost: also covers 413/429 responses


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # FastAPI's default echoes the offending input back; uploads can contain secrets, so drop it.
    errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()[:20]]
    return JSONResponse({"detail": errors}, status.HTTP_422_UNPROCESSABLE_CONTENT)


@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception):
    # Starlette's default is a text/plain 500; keep the {"detail": ...} shape of every other error. The exception
    # goes to the log (through the redaction filter), never to the client.
    log.error("unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
    return JSONResponse({"detail": "Internal server error"}, status.HTTP_500_INTERNAL_SERVER_ERROR)


for module in (auth, repositories, scans, exceptions, dashboard, system, users, webhooks):
    app.include_router(module.router)
app.include_router(repositories.templates_router)


@app.get("/api/health", tags=["health"])
def health(db: Annotated[Session, Depends(get_db)]):
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        log.exception("database health check failed")
        return JSONResponse({"status": "degraded", "database": "unreachable"}, status_code=503)
    return {"status": "ok", "database": "ok"}
