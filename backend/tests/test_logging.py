"""Tests for structured JSON logging, secret redaction, and LGPD PII masking."""

import io
import json
import logging

import structlog

from app.core.logging import (
    MASKED_CPF,
    MASKED_EMAIL,
    REDACTED_VALUE,
    configure_logging,
    redact_sensitive_data,
)


def test_redact_sensitive_data_masks_secrets_and_pii() -> None:
    event = {
        "event": "auth_attempt",
        "password": "MySecretPassword123",
        "api_token": "tok_abc123",
        "nested": {
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "detail": "Analista joao.silva@corp.local CPF 123.456.789-00",
        },
        "items": ["Basic dXNlcjpwYXNz"],
    }

    sanitized = redact_sensitive_data(None, "info", event)

    assert sanitized["password"] == REDACTED_VALUE
    assert sanitized["api_token"] == REDACTED_VALUE
    nested = sanitized["nested"]
    assert isinstance(nested, dict)
    assert nested["authorization"] == REDACTED_VALUE
    assert MASKED_EMAIL in nested["detail"]
    assert MASKED_CPF in nested["detail"]
    assert "joao.silva@corp.local" not in nested["detail"]
    assert "123.456.789-00" not in nested["detail"]
    assert sanitized["items"] == [f"Basic {REDACTED_VALUE}"]


def test_structured_logging_outputs_valid_json_with_correlation_id() -> None:
    configure_logging("INFO")
    stream = io.StringIO()
    root_logger = logging.getLogger()
    formatter = root_logger.handlers[0].formatter
    mem_handler = logging.StreamHandler(stream)
    mem_handler.setFormatter(formatter)
    root_logger.addHandler(mem_handler)

    try:
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(correlation_id="corr-test-9999")
        logger = structlog.get_logger("test.logger")
        logger.info("alert_ingested", source_tool="qradar", secret_key="do-not-leak")
    finally:
        structlog.contextvars.clear_contextvars()
        root_logger.removeHandler(mem_handler)

    raw_line = stream.getvalue().strip().splitlines()[-1]
    parsed = json.loads(raw_line)
    assert parsed["event"] == "alert_ingested"
    assert parsed["correlation_id"] == "corr-test-9999"
    assert parsed["source_tool"] == "qradar"
    assert parsed["secret_key"] == REDACTED_VALUE
    assert "timestamp" in parsed
