"""ASGI middleware for validated request correlation IDs."""

import re
import uuid

import structlog
from starlette.types import ASGIApp, Message, Receive, Scope, Send

CORRELATION_ID_HEADER = "x-correlation-id"
_VALID_CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


def resolve_correlation_id(raw_value: str | None) -> str:
    """Validate an incoming correlation ID or generate a fresh UUID4."""
    if raw_value and _VALID_CORRELATION_ID_RE.fullmatch(raw_value):
        return raw_value
    return str(uuid.uuid4())


class CorrelationIdMiddleware:
    """Bind a sanitized correlation_id to structlog context and response headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_header: str | None = None
        for header_name, header_value in scope.get("headers", ()):
            if header_name.lower() == b"x-correlation-id":
                raw_header = header_value.decode("latin-1").strip()
                break

        correlation_id = resolve_correlation_id(raw_header)
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(correlation_id=correlation_id)

        async def send_with_correlation(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                headers = [
                    (k, v) for k, v in headers if k.lower() != b"x-correlation-id"
                ]
                headers.append((b"x-correlation-id", correlation_id.encode("ascii")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_with_correlation)
        finally:
            structlog.contextvars.clear_contextvars()
