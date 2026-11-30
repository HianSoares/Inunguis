"""Typed application settings loaded from environment variables."""

import json
from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized configuration for Inunguis SOAR backend."""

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

    oidc_enabled: bool = False
    oidc_issuer_url: str | None = None
    oidc_client_id: str | None = "inunguis-soar"
    oidc_client_secret: SecretStr | None = None
    oidc_redirect_uri: str = "http://localhost:3000/login"
    oidc_role_claim: str = "realm_access.roles"
    oidc_role_map_json: str = (
        '{"inunguis-admin":"admin","inunguis-n2":"soc_analyst_n2",'
        '"inunguis-n1":"soc_analyst_n1","inunguis-eng":"detection_engineer"}'
    )
    oidc_jwks_cache_ttl_seconds: int = 3600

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

    writeback_enabled: bool = False
    qradar_default_closing_reason_id: int = 1
    qradar_closing_reason_map_json: str = "{}"
    writeback_timeout_seconds: int = 10

    notifications_enabled: bool = False
    notifications_min_severity: Literal["critical", "high"] = "critical"
    notifications_on_cross_tool_incident: bool = True
    teams_webhook_url: SecretStr | None = None
    telegram_bot_token: SecretStr | None = None
    telegram_chat_id: str | None = None
    inunguis_public_url: str = "http://localhost:3000"

    threat_intel_enabled: bool = False
    threat_intel_cache_ttl_seconds: int = 86400
    threat_intel_timeout_seconds: int = 5
    abuseipdb_api_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    greynoise_api_key: SecretStr | None = None

    ad_enrichment_enabled: bool = False
    ad_ldap_url: str = ""
    ad_bind_dn: str = ""
    ad_bind_password: SecretStr | None = None
    ad_base_dn: str = ""
    ad_privileged_groups: str = "Domain Admins,Enterprise Admins,Administrators,Schema Admins"
    ad_cache_ttl_seconds: int = 3600
    ad_tls_verify: bool = True

    playbooks_enabled: bool = False
    playbooks_dry_run: bool = True
    playbooks_dir: str = "app/playbooks/definitions"

    containment_enabled: bool = False
    qradar_blocklist_reference_set: str = "Inunguis_Blocked_IPs"
    containment_timeout_seconds: int = 10

    qradar_base_url: str | None = None
    trend_v1_base_url: str | None = None
    wazuh_indexer_url: str | None = None
    wazuh_indexer_user: str | None = None
    wazuh_min_rule_level: int = 7
    wazuh_lookback_hours: int = 24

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

    @property
    def qradar_closing_reason_map(self) -> dict[str, int]:
        """Parse JSON mapping from resolution labels to QRadar closing_reason_id integers."""
        raw = self.qradar_closing_reason_map_json.strip()
        if not raw:
            return {}
        try:
            parsed: object = json.loads(raw)
        except ValueError:
            return {}
        if not isinstance(parsed, dict):
            return {}
        resolved: dict[str, int] = {}
        for key, value in parsed.items():
            if (
                isinstance(key, str)
                and isinstance(value, int)
                and not isinstance(value, bool)
                and value > 0
            ):
                resolved[key.strip().lower()] = value
        return resolved

    @property
    def ad_privileged_groups_set(self) -> frozenset[str]:
        """Return normalized lowercase names of privileged Active Directory groups."""
        return frozenset(
            item.strip().lower()
            for item in self.ad_privileged_groups.split(",")
            if item.strip()
        )

    @property
    def oidc_role_map(self) -> dict[str, str]:
        """Parse JSON mapping from external OIDC group/role names to Inunguis RBAC roles."""
        raw = self.oidc_role_map_json.strip()
        if not raw:
            return {}
        try:
            parsed: object = json.loads(raw)
        except ValueError:
            return {}
        if not isinstance(parsed, dict):
            return {}
        return {
            str(k).strip().lower(): str(v).strip()
            for k, v in parsed.items()
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
        }


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
