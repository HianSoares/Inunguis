"""LGPD PII masking and credential redaction utilities for logs and alert payloads."""

import re
from typing import Any

REDACTED_VALUE = "[REDACTED]"
MASKED_EMAIL = "[MASKED_EMAIL]"
MASKED_CPF = "[MASKED_CPF]"
MASKED_PHONE = "[MASKED_PHONE]"

LOG_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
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

PAYLOAD_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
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
    "cpf",
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*",
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_BR_PHONE_RE = re.compile(r"(?<!\d)(?:\+55\s?)?(?:\(?\d{2}\)?\s?)9?\d{4}-\d{4}(?!\d)")


def is_sensitive_log_key(key: str) -> bool:
    """Return True when a structured log key must always be redacted."""
    lowered = key.lower()
    return any(token in lowered for token in LOG_SENSITIVE_KEY_TOKENS)


def is_sensitive_payload_key(key: str) -> bool:
    """Return True when an API payload key holds credentials or direct PII."""
    lowered = key.lower()
    return any(token in lowered for token in PAYLOAD_SENSITIVE_KEY_TOKENS)


def mask_pii_text(value: str, *, mask_pii: bool = True) -> str:
    """Redact credentials and optionally mask LGPD PII in plain strings."""
    sanitized = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)} {REDACTED_VALUE}", value)
    if mask_pii:
        sanitized = _EMAIL_RE.sub(MASKED_EMAIL, sanitized)
        sanitized = _CPF_RE.sub(MASKED_CPF, sanitized)
        sanitized = _BR_PHONE_RE.sub(MASKED_PHONE, sanitized)
    return sanitized


def sanitize_log_value(value: Any, *, mask_pii: bool) -> Any:
    """Recursively sanitize structured log values."""
    if isinstance(value, str):
        return mask_pii_text(value, mask_pii=mask_pii)
    if isinstance(value, dict):
        return {
            k: (
                REDACTED_VALUE
                if isinstance(k, str) and is_sensitive_log_key(k)
                else sanitize_log_value(v, mask_pii=mask_pii)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [sanitize_log_value(item, mask_pii=mask_pii) for item in value]
    if isinstance(value, tuple):
        return tuple(sanitize_log_value(item, mask_pii=mask_pii) for item in value)
    return value


def mask_pii_payload(value: Any, *, enabled: bool = True) -> Any:
    """Recursively mask PII and secrets inside alert raw payloads when enabled."""
    if not enabled:
        return value
    if isinstance(value, str):
        return mask_pii_text(value, mask_pii=True)
    if isinstance(value, dict):
        return {
            k: (
                REDACTED_VALUE
                if isinstance(k, str) and is_sensitive_payload_key(k)
                else mask_pii_payload(v, enabled=True)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [mask_pii_payload(item, enabled=True) for item in value]
    if isinstance(value, tuple):
        return tuple(mask_pii_payload(item, enabled=True) for item in value)
    return value
