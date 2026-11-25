"""Structured JSON logging configuration delegating redaction to LGPD module."""

import logging
import sys

import structlog
from structlog.typing import EventDict, Processor, WrappedLogger

from app.core.config import get_settings
from app.core.lgpd import (
    MASKED_CPF,
    MASKED_EMAIL,
    REDACTED_VALUE,
    is_sensitive_log_key,
    sanitize_log_value,
)

__all__ = [
    "MASKED_CPF",
    "MASKED_EMAIL",
    "REDACTED_VALUE",
    "configure_logging",
    "redact_sensitive_data",
]


def redact_sensitive_data(
    _logger: WrappedLogger,
    _method_name: str,
    event_dict: EventDict,
) -> EventDict:
    """Redact credentials, tokens, and optional LGPD PII from structured log events."""
    mask_pii = get_settings().lgpd_pii_masking_enabled
    cleaned: EventDict = {}
    for key, value in event_dict.items():
        if is_sensitive_log_key(key):
            cleaned[key] = REDACTED_VALUE
        else:
            cleaned[key] = sanitize_log_value(value, mask_pii=mask_pii)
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
