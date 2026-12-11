"""Localhost-only API hardening: bind guard, Host/Origin validation, and per-session token."""

from __future__ import annotations

import secrets
from urllib.parse import urlparse

from fastapi import HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

ALLOWED_BIND_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_REQUEST_HOSTNAMES = {"127.0.0.1", "localhost"}


def validate_bind_host(host: str) -> str:
    """Enforce strict loopback-only server binding (reject 0.0.0.0, ::, or LAN IPs)."""
    normalized = host.strip().lower()
    if normalized not in ALLOWED_BIND_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host '{host}'. Only 127.0.0.1 / localhost is permitted."
        )
    return normalized


def generate_session_token() -> str:
    """Generate a cryptographically random per-session API token."""
    return secrets.token_urlsafe(32)


def is_valid_local_host_header(host_header: str | None) -> bool:
    """Validate Host header to defeat DNS-rebinding attacks."""
    if not host_header:
        return False
    raw = host_header.strip().lower()
    # Strip :port safely (no IPv6 brackets needed for 127.0.0.1/localhost)
    hostname = raw.split(":", 1)[0]
    return hostname in ALLOWED_REQUEST_HOSTNAMES


def is_valid_local_origin(origin_header: str | None) -> bool:
    """Validate Origin header when present to prevent cross-origin CSRF."""
    if origin_header is None:
        return True
    raw = origin_header.strip()
    if not raw or raw.lower() == "null":
        return False
    parsed = urlparse(raw)
    if parsed.scheme != "http":
        return False
    return (parsed.hostname or "").lower() in ALLOWED_REQUEST_HOSTNAMES


class LocalhostSecurityMiddleware(BaseHTTPMiddleware):
    """Reject non-local Host/Origin headers and attach offline CSP headers."""

    async def dispatch(self, request: Request, call_next) -> Response:
        host_hdr = request.headers.get("host")
        if not is_valid_local_host_header(host_hdr):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Forbidden Host header (DNS-rebinding defense)."},
            )

        origin_hdr = request.headers.get("origin")
        if not is_valid_local_origin(origin_hdr):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Forbidden Origin header (CSRF defense)."},
            )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self';"
        )
        return response


def require_session_token(request: Request) -> None:
    """FastAPI dependency requiring valid per-session token on /api/* endpoints."""
    expected: str = request.app.state.session_token
    token = request.headers.get("x-trustlens-token")
    if not token:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()

    if not token or not secrets.compare_digest(token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid session token.",
        )
