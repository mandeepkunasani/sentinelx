"""HTTP hardening: secure headers, rate limiting, uniform error envelope, request metrics."""
import time

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware

from app.core import metrics
from app.core.config import get_settings
from app.core.deps import client_ip, get_redis

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}
DOCS_CSP = "default-src 'self' cdn.jsdelivr.net; img-src 'self' data: fastapi.tiangolo.com; " \
           "style-src 'self' 'unsafe-inline' cdn.jsdelivr.net; script-src 'self' 'unsafe-inline' cdn.jsdelivr.net"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if request.url.path.startswith("/api/docs"):
            response.headers["Content-Security-Policy"] = DOCS_CSP
        if get_settings().env == "production":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        route = request.scope.get("route")
        metrics.HTTP_LATENCY.labels(request.method, getattr(route, "path", "unmatched"),
                                    str(response.status_code)).observe(time.perf_counter() - start)
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Fixed one-minute window per client IP in Redis. Login gets a much tighter budget.
    Fails open (logs a metric) if Redis is down, so monitoring isn't lost to a cache outage."""

    async def dispatch(self, request: Request, call_next):
        s = get_settings()
        path = request.url.path
        if path.startswith(("/health", "/metrics")) or s.env == "test":
            return await call_next(request)
        is_login = path.endswith(("/auth/login", "/auth/mfa/verify", "/auth/register"))
        limit = s.login_rate_limit_per_minute if is_login else s.rate_limit_per_minute
        bucket = f"rl:{'login' if is_login else 'api'}:{client_ip(request)}:{int(time.time() // 60)}"
        try:
            r = get_redis()
            n = r.incr(bucket)
            if n == 1:
                r.expire(bucket, 70)
        except Exception:
            metrics.RATE_LIMIT_ERRORS.inc()
            return await call_next(request)
        if n > limit:
            return JSONResponse({"error": {"code": "rate_limited", "message": "Too many requests"}},
                                status_code=429, headers={"Retry-After": "60"})
        return await call_next(request)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(StarletteHTTPException)
    async def http_exc(_: Request, exc: StarletteHTTPException):
        return JSONResponse({"error": {"code": f"http_{exc.status_code}", "message": exc.detail}},
                            status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def validation_exc(_: Request, exc: RequestValidationError):
        errors = [{"loc": e.get("loc"), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
        return JSONResponse({"error": {"code": "validation_error", "message": "Invalid request",
                                       "details": errors}}, status_code=422)

    @app.exception_handler(ValueError)
    async def value_exc(_: Request, exc: ValueError):
        return JSONResponse({"error": {"code": "invalid", "message": str(exc)}}, status_code=400)
