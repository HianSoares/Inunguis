"""Tests for typed Settings configuration."""

from pydantic import SecretStr

from app.core.config import Settings


def test_settings_defaults_and_cors_parsing() -> None:
    settings = Settings(
        _env_file=None,
        cors_origins="http://localhost:3000, https://soc.corp.local ",
    )

    assert settings.app_name == "HUB SOAR"
    assert settings.ingestion_mock_mode is True
    assert settings.lgpd_pii_masking_enabled is True
    assert settings.cors_origins_list == [
        "http://localhost:3000",
        "https://soc.corp.local",
    ]


def test_secret_fields_do_not_expose_plaintext() -> None:
    settings = Settings(
        _env_file=None,
        jwt_secret_key=SecretStr("super-secret-jwt-key"),
        qradar_sec_token=SecretStr("qradar-secret-token"),
    )

    serialized = repr(settings)
    assert "super-secret-jwt-key" not in serialized
    assert "qradar-secret-token" not in serialized
