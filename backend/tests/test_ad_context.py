"""Unit tests for read-only AdContextService, LDAP injection escaping, and Redis cache."""

from typing import Any

from pydantic import SecretStr

from app.core.config import Settings
from app.models.enums import EntityType
from app.services.ad_context_service import AdContextService, build_ldap_filter


class _MemoryRedis:
    """Minimal async Redis stub storing JSON values with TTL verification."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.ttls: dict[str, int] = {}

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def set(self, key: str, value: str, *, ex: int | None = None) -> bool:
        self.store[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True


def _ad_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "ad_enrichment_enabled": True,
        "ad_ldap_url": "ldaps://dc01.corp.local:636",
        "ad_bind_dn": "CN=svc-inunguis-ro,OU=ServiceAccounts,DC=corp,DC=local",
        "ad_bind_password": SecretStr("read-only-test-pass"),
        "ad_base_dn": "DC=corp,DC=local",
        "ad_privileged_groups": "Domain Admins,Enterprise Admins,Administrators,Schema Admins",
        "ad_cache_ttl_seconds": 3600,
        "ad_tls_verify": True,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_build_ldap_filter_escapes_ldap_injection_payloads() -> None:
    payload = "admin)(|(objectClass=*)"
    ldap_filter = build_ldap_filter("user", payload)

    assert "\\2a" in ldap_filter
    assert "\\28" in ldap_filter
    assert "\\29" in ldap_filter
    assert "admin)(|" not in ldap_filter
    assert "(objectClass=*)" not in ldap_filter

    prefixed = build_ldap_filter("user", "CORP\\maria.silva")
    assert "(sAMAccountName=maria.silva)" in prefixed


async def test_ad_context_detects_privileged_groups_and_disabled_account() -> None:
    def fake_ldap(_settings: Settings, ldap_filter: str, entity_type: str) -> dict[str, Any] | None:
        assert entity_type == "user"
        if "maria.silva" in ldap_filter:
            return {
                "sam_account_name": "maria.silva",
                "display_name": "Maria Silva",
                "department": "SecOps",
                "title": "Senior Security Engineer",
                "user_account_control": 512,
                "member_of": [
                    "CN=SOC Team,OU=Groups,DC=corp,DC=local",
                    "CN=Domain Admins,CN=Users,DC=corp,DC=local",
                ],
                "distinguished_name": "CN=Maria Silva,OU=SecOps,OU=TI,DC=corp,DC=local",
            }
        if "conta.inativa" in ldap_filter:
            return {
                "sam_account_name": "conta.inativa",
                "display_name": "Conta Inativa",
                "department": "Financeiro",
                "title": "Analista",
                "user_account_control": 514,  # ACCOUNTDISABLE (0x2)
                "member_of": [],
                "distinguished_name": "CN=Conta Inativa,OU=Desligados,DC=corp,DC=local",
            }
        return None

    service = AdContextService(_ad_settings(), ldap_query_fn=fake_ldap)

    priv_ctx = await service.lookup_identity("CORP\\maria.silva", entity_type="user")
    assert priv_ctx.found is True
    assert priv_ctx.sam_account_name == "maria.silva"
    assert priv_ctx.display_name == "Maria Silva"
    assert priv_ctx.department == "SecOps"
    assert priv_ctx.enabled is True
    assert priv_ctx.is_privileged is True
    assert priv_ctx.matched_privileged_groups == ("Domain Admins",)
    assert priv_ctx.ou == "SecOps / TI"

    disabled_ctx = await service.lookup_identity("conta.inativa", entity_type="user")
    assert disabled_ctx.found is True
    assert disabled_ctx.enabled is False
    assert disabled_ctx.is_privileged is False

    summary = await service.enrich_identities(
        [
            (EntityType.USER, "maria.silva"),
            (EntityType.IP, "10.0.0.1"),
        ]
    )
    assert summary["bonus_score"] == 15
    assert len(summary["identities"]) == 1
    assert summary["identities"][0]["is_privileged"] is True
    assert "Domain Admins" in summary["reasons"][0]


async def test_ad_context_redis_cache_hit_and_miss() -> None:
    ldap_calls = 0

    def fake_ldap(_settings: Settings, _ldap_filter: str, _entity_type: str) -> dict[str, Any]:
        nonlocal ldap_calls
        ldap_calls += 1
        return {
            "sam_account_name": "jdoe",
            "display_name": "John Doe",
            "department": "Infra",
            "title": "SysAdmin",
            "user_account_control": 512,
            "member_of": ["CN=Administrators,CN=Builtin,DC=corp,DC=local"],
            "distinguished_name": "CN=John Doe,OU=Infra,DC=corp,DC=local",
        }

    redis = _MemoryRedis()
    service = AdContextService(
        _ad_settings(),
        redis_client=redis,  # type: ignore[arg-type]
        ldap_query_fn=fake_ldap,
    )

    first = await service.lookup_identity("jdoe", entity_type="user")
    assert ldap_calls == 1
    assert first.cached is False
    assert first.is_privileged is True
    assert redis.ttls["inunguis:ad:user:jdoe"] == 3600

    second = await service.lookup_identity("jdoe", entity_type="user")
    assert ldap_calls == 1
    assert second.cached is True
    assert second.display_name == "John Doe"
    assert second.matched_privileged_groups == ("Administrators",)


async def test_ad_context_safe_fallback_when_disabled_or_offline() -> None:
    called = False

    def failing_ldap(_settings: Settings, _ldap_filter: str, _entity_type: str) -> None:
        nonlocal called
        called = True
        raise OSError("Connection refused to dc01.corp.local:636")

    disabled_svc = AdContextService(
        _ad_settings(ad_enrichment_enabled=False),
        ldap_query_fn=failing_ldap,
    )
    res_disabled = await disabled_svc.lookup_identity("jdoe", entity_type="user")
    assert called is False
    assert res_disabled.found is False

    offline_svc = AdContextService(
        _ad_settings(ad_enrichment_enabled=True),
        ldap_query_fn=failing_ldap,
    )
    res_offline = await offline_svc.enrich_identities([(EntityType.USER, "jdoe")])
    assert called is True
    assert res_offline["bonus_score"] == 0
    assert res_offline["identities"] == []
