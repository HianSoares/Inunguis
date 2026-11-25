"""AppSec hardening utilities: strict CORS validation, security headers, and rate limiting."""

import json
import math
import time
from collections import defaultdict, deque
from urllib.parse import urlparse

import structlog
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = structlog.get_logger(__name__)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_API_CSP_POLICY = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
_NO_STORE_PREFIXES: tuple[str, ...] = ("/api/v1/auth", "/api/v1/audit-logs")


def validate_cors_origins(
    origins: list[str],
    *,
    is_production: bool,
) -> list[str]:
    """Validate explicit CORS origins and block wildcards or insecure HTTP in prod."""
    validated: list[str] = []
    for origin in origins:
        cleaned = origin.strip().rstrip("/")
        if not cleaned or cleaned == "*":
            raise ValueError("Wildcard '*' or empty CORS origins are prohibited.")

        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
            raise ValueError(f"Invalid CORS origin URL: {origin}")
        if parsed.username or parsed.password:
            raise ValueError(f"Credentials are prohibited inside CORS origin: {origin}")

        host = parsed.hostname.lower()
        if is_production and parsed.scheme != "https" and host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Non-loopback HTTP CORS origin prohibited in production: {origin}"
            )
        validated.append(cleaned)
    return validated


class SecurityHeadersMiddleware:
    """Inject mandatory OWASP HTTP security headers across all API responses."""

    def __init__(self, app: ASGIApp, *, is_production: bool = False) -> None:
        self._app = app
        self._is_production = is_production

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        require_no_store = any(path.startswith(prefix) for prefix in _NO_STORE_PREFIXES)

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in raw_headers}

                defaults: list[tuple[bytes, bytes]] = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"content-security-policy", _API_CSP_POLICY.encode("ascii")),
                    (b"x-permitted-cross-domain-policies", b"none"),
                ]
                if require_no_store:
                    defaults.append((b"cache-control", b"no-store"))
                if self._is_production:
                    defaults.append(
                        (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                    )

                for header_key, header_val in defaults:
                    if header_key not in existing_names:
                        raw_headers.append((header_key, header_val))
                        existing_names.add(header_key)

                message["headers"] = raw_headers
            await send(message)

        await self._app(scope, receive, send_with_security_headers)


class RateLimitMiddleware:
    """Sliding-window in-process rate limiter for authentication and heavy endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        login_limit: int = 10,
        sensitive_limit: int = 30,
        window_seconds: int = 60,
    ) -> None:
        self._app = app
        self._login_limit = max(1, login_limit)
        self._sensitive_limit = max(1, sensitive_limit)
        self._window_seconds = max(1, window_seconds)
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def _resolve_rule(self, method: str, path: str) -> tuple[str, int] | None:
        if method == "POST" and path == "/api/v1/auth/login":
            return ("auth_login", self._login_limit)
        if method == "POST" and path == "/api/v1/auth/refresh":
            return ("auth_refresh", self._sensitive_limit)
        if method == "POST" and path == "/api/v1/ingestion/sync":
            return ("ingestion_sync", self._sensitive_limit)
        if method == "GET" and path == "/api/v1/reports/tuning":
            return ("tuning_report", self._sensitive_limit)
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        rule = self._resolve_rule(method, path)
        if rule is None:
            await self._app(scope, receive, send)
            return

        bucket_name, max_requests = rule
        client_info = scope.get("client")
        client_ip = (
            str(client_info[0])
            if isinstance(client_info, tuple) and client_info
            else "local"
        )

        now = time.monotonic()
        cutoff = now - self._window_seconds
        events = self._buckets[(bucket_name, client_ip)]
        while events and events[0] <= cutoff:
            events.popleft()

        if len(events) >= max_requests:
            retry_after = max(1, math.ceil((events[0] + self._window_seconds) - now))
            logger.warning(
                "rate_limit_exceeded",
                bucket=bucket_name,
                path=path,
                client_ip=client_ip,
                retry_after_seconds=retry_after,
            )
            payload = json.dumps(
                {
                    "detail": (
                        "Rate limit exceeded for sensitive endpoint. Try again later."
                    )
                }
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"retry-after", str(retry_after).encode("ascii")),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": payload})
            return

        events.append(now)
        await self._app(scope, receive, send)
