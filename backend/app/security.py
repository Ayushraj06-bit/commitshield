"""HTTP hardening middleware: per-client rate limits and security headers."""

import logging
import math
import time

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

from app.config import settings

log = logging.getLogger("commitshield.security")

DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def client_ip(scope) -> str:
    """The caller's IP. Proxy headers are only trusted when TRUST_PROXY_HEADERS is set (e.g. behind the tunnel);
    otherwise anyone could spoof them to dodge rate limits."""
    headers = dict(scope.get("headers") or [])
    if settings.trust_proxy_headers:
        forwarded = headers.get(b"cf-connecting-ip") or headers.get(b"x-forwarded-for", b"").split(b",")[0]
        if forwarded.strip():
            return forwarded.strip().decode(errors="replace")
    client = scope.get("client")
    return client[0] if client else "unknown"


class MemoryStore:
    """Counters in this process only (tests, or RATE_LIMIT_STORE=memory for a single worker)."""

    def __init__(self):
        self.counts: dict[tuple[str, int], int] = {}

    def hit(self, key: str, window: int) -> int:
        if len(self.counts) > 50_000:  # drop stale windows so memory stays bounded
            self.counts = {k: v for k, v in self.counts.items() if k[1] >= window}
        self.counts[(key, window)] = self.counts.get((key, window), 0) + 1
        return self.counts[(key, window)]


class DatabaseStore:
    """Counters in PostgreSQL: one atomic upsert per request, shared by every API worker and replica."""

    def __init__(self, session_factory=None):
        self.session_factory = session_factory

    def hit(self, key: str, window: int) -> int:
        from sqlalchemy.dialects.postgresql import insert

        from app.db import SessionLocal
        from app.models import RateLimitWindow

        with (self.session_factory or SessionLocal)() as db:
            count = db.execute(
                insert(RateLimitWindow).values(key=key, window=window, count=1)
                .on_conflict_do_update(index_elements=["key", "window"], set_={"count": RateLimitWindow.count + 1})
                .returning(RateLimitWindow.count)
            ).scalar_one()
            db.commit()
        return count


class RateLimiter:
    """Fixed one-minute windows per (rule, client IP). Rules match by path prefix; first match wins."""

    def __init__(self, store=None):
        self.store = store or (MemoryStore() if settings.rate_limit_store == "memory" else DatabaseStore())

    def rules(self) -> list[tuple[str, int]]:
        return [
            ("/api/auth/", settings.rate_limit_auth_per_minute),
            ("/api/scans/results", settings.rate_limit_upload_per_minute),
            ("/api/webhooks/", settings.rate_limit_webhook_per_minute),
            ("/api/", settings.rate_limit_per_minute),
        ]

    def check(self, path: str, ip: str, now: float) -> int | None:
        """None if allowed, otherwise seconds until the window resets."""
        for prefix, limit in self.rules():
            if path.startswith(prefix):
                window = int(now // 60)
                try:
                    count = self.store.hit(f"{prefix}|{ip}"[:200], window)
                except Exception:  # noqa: BLE001 - a broken counter store must not take the API down
                    log.warning("rate-limit store unavailable; allowing request", exc_info=True)
                    return None
                return max(1, math.ceil((window + 1) * 60 - now)) if count > limit else None
        return None


limiter = RateLimiter()


class RateLimitMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and settings.rate_limit_enabled:
            retry = await run_in_threadpool(limiter.check, scope["path"], client_ip(scope), time.time())
            if retry is not None:
                response = JSONResponse({"detail": "Too many requests; slow down."}, status_code=429,
                                        headers={"Retry-After": str(retry)})
                return await response(scope, receive, send)
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        headers_in = dict(scope.get("headers") or [])
        https = scope.get("scheme") == "https" or (
            settings.trust_proxy_headers and headers_in.get(b"x-forwarded-proto") == b"https")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("X-Frame-Options", "DENY")
                headers.setdefault("Referrer-Policy", "no-referrer")
                headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
                headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
                if not path.startswith(DOCS_PATHS):  # Swagger UI needs its own scripts; everything else is JSON
                    headers.setdefault("Content-Security-Policy", API_CSP)
                if path.startswith("/api/"):
                    headers.setdefault("Cache-Control", "no-store")
                if https:
                    headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            await send(message)

        await self.app(scope, receive, send_with_headers)
