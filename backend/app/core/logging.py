"""Structured JSON logging configuration with secret and PII redaction."""

import logging
import re
import sys
from typing import Any

import structlog
from structlog.typing import EventDict, Processor, WrappedLogger

from app.core.config import get_settings

REDACTED_VALUE = "[REDACTED]"
MASKED_EMAIL = "[MASKED_EMAIL]"
MASKED_CPF = "[MASKED_CPF]"

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "hash",
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*",
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(token in lowered for token in _SENSITIVE_KEY_TOKENS)


def _sanitize_string(value: str, mask_pii: bool) -> str:
    sanitized = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)} {REDACTED_VALUE}", value)
    if mask_pii:
        sanitized = _EMAIL_RE.sub(MASKED_EMAIL, sanitized)
        sanitized = _CPF_RE.sub(MASKED_CPF, sanitized)
    return sanitized


def _sanitize_value(value: Any, mask_pii: bool) -> Any:
    if isinstance(value, str):
        return _sanitize_string(value, mask_pii=mask_pii)
    if isinstance(value, dict):
        return {
            k: (
                REDACTED_VALUE
                if isinstance(k, str) and _is_sensitive_key(k)
                else _sanitize_value(v, mask_pii=mask_pii)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_value(item, mask_pii=mask_pii) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_value(item, mask_pii=mask_pii) for item in value)
    return value


def redact_sensitive_data(
    _logger: WrappedLogger,
    _method_name: str,
    event_dict: EventDict,
) -> EventDict:
    """Redact credentials, tokens, and optional LGPD PII from structured log events."""
    mask_pii = get_settings().lgpd_pii_masking_enabled
    cleaned: EventDict = {}
    for key, value in event_dict.items():
        if _is_sensitive_key(key):
            cleaned[key] = REDACTED_VALUE
        else:
            cleaned[key] = _sanitize_value(value, mask_pii=mask_pii)
    return cleaned


def configure_logging(log_level: str = "INFO") -> None:
    """Configure stdlib logging and structlog to emit JSON to stdout."""
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    shared_processors: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True, key="timestamp"),
        redact_sensitive_data,
    ]

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(),
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(numeric_level)

    for uvicorn_logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(uvicorn_logger_name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
