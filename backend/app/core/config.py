"""Typed application settings loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration for HUB SOAR backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "HUB SOAR"
    app_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    cors_origins: str = "http://localhost:3000"

    lgpd_pii_masking_enabled: bool = True
    raw_payload_retention_days: int = 180
    auth_provider: Literal["local", "ldap", "oidc"] = "local"
    auth_require_jwt: bool = False
    jwt_algorithm: Literal["HS256"] = "HS256"
    jwt_access_token_expire_minutes: int = 30
    jwt_refresh_token_expire_days: int = 7

    rate_limit_enabled: bool = True
    rate_limit_login_per_minute: int = 10
    rate_limit_sensitive_per_minute: int = 30
    rate_limit_window_seconds: int = 60

    ldap_url: str | None = None
    ldap_base_dn: str | None = None
    ldap_bind_dn: str | None = None
    ldap_bind_password: SecretStr | None = None

    oidc_issuer_url: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: SecretStr | None = None

    ingestion_mock_mode: bool = True
    ingestion_manual_sync_enabled: bool = True
    ingestion_poll_interval_seconds: int = 60
    ingestion_lock_ttl_seconds: int = 180
    ttl_expiration_interval_seconds: int = 3600
    correlation_window_minutes: int = 60
    spike_window_minutes: int = 60
    embedding_backend: Literal["local_hash", "sentence_transformers"] = "local_hash"
    embedding_model_name: str = "local-hash-384"
    embedding_dimension: int = 384
    layer2_similarity_threshold: float = 0.88
    layer2_min_similar_cases: int = 3
    connector_http_timeout_seconds: float = 15.0
    connector_tls_verify: bool = True
    custom_ca_bundle_path: str | None = None

    qradar_base_url: str | None = None
    trend_v1_base_url: str | None = None
    wazuh_indexer_url: str | None = None
    wazuh_indexer_user: str | None = None

    database_url: SecretStr | None = None
    redis_url: SecretStr | None = None
    celery_broker_url: SecretStr | None = None
    celery_result_backend: SecretStr | None = None
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout_seconds: int = 30
    readiness_check_timeout_seconds: float = 3.0

    jwt_secret_key: SecretStr | None = None
    qradar_sec_token: SecretStr | None = None
    trend_v1_api_token: SecretStr | None = None
    wazuh_indexer_password: SecretStr | None = None

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def effective_require_jwt(self) -> bool:
        """Require Bearer JWT strictly in production or when explicitly enabled."""
        return self.auth_require_jwt or self.app_env == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
