"""Unit tests for ThreatIntelService, private-IP blocking, Redis cache, and risk bonus."""

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings
from app.main import create_app
from app.models.enums import AlertSeverity, CriticalityTier, EntityType
from app.services.enrichment_service import AlertEnrichmentService
from app.services.risk_score import RiskScoreInput, RiskScoreService
from app.services.threat_intel_service import ThreatIntelService, is_public_ip


class _MemoryRedis:
    """In-memory async Redis stub supporting GET and SET EX."""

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


def _ti_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "threat_intel_enabled": True,
        "threat_intel_cache_ttl_seconds": 86400,
        "threat_intel_timeout_seconds": 5,
        "abuseipdb_api_key": SecretStr("abuse-test-key"),
        "virustotal_api_key": SecretStr("vt-test-key"),
        "greynoise_api_key": SecretStr("gn-test-key"),
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_is_public_ip_blocks_private_reserved_and_allows_global() -> None:
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("172.16.20.4") is False
    assert is_public_ip("192.168.1.50") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("fc00::1") is False
    assert is_public_ip("not-an-ip") is False

    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("1.1.1.1") is True
    assert is_public_ip("185.220.101.1") is True


async def test_threat_intel_never_calls_http_for_private_ips() -> None:
    http_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200, json={})

    service = ThreatIntelService(
        _ti_settings(),
        redis_client=_MemoryRedis(),  # type: ignore[arg-type]
        transport=httpx.MockTransport(handler),
    )

    result = await service.enrich_iocs(
        [
            (EntityType.IP, "10.10.0.15"),
            (EntityType.IP, "172.18.4.20"),
            (EntityType.IP, "192.168.100.1"),
            (EntityType.IP, "127.0.0.1"),
        ]
    )

    assert http_calls == 0
    assert result["bonus_score"] == 0
    assert len(result["iocs"]) == 4
    assert all(ioc["verdict"] == "skipped" for ioc in result["iocs"])
    assert all(ioc["skipped_reason"] == "private_or_reserved_ip" for ioc in result["iocs"])


async def test_threat_intel_redis_cache_hit_and_miss() -> None:
    http_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        http_calls.append(url)
        if "abuseipdb.com" in url:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "abuseConfidenceScore": 92,
                        "totalReports": 41,
                        "countryCode": "NL",
                        "isp": "Example Hosting",
                    }
                },
            )
        if "virustotal.com" in url:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 8,
                                "suspicious": 2,
                                "harmless": 55,
                                "undetected": 7,
                            }
                        }
                    }
                },
            )
        if "greynoise.io" in url:
            return httpx.Response(
                200,
                json={
                    "noise": True,
                    "riot": False,
                    "classification": "malicious",
                    "name": "Scanner",
                },
            )
        return httpx.Response(404)

    redis = _MemoryRedis()
    service = ThreatIntelService(
        _ti_settings(),
        redis_client=redis,  # type: ignore[arg-type]
        transport=httpx.MockTransport(handler),
    )

    first = await service.enrich_iocs([(EntityType.IP, "185.220.101.1")])
    assert len(http_calls) == 3
    assert first["bonus_score"] == 20
    assert first["iocs"][0]["verdict"] == "malicious"
    assert first["iocs"][0]["providers"]["abuseipdb"]["cached"] is False
    assert first["iocs"][0]["providers"]["virustotal"]["total_engines"] == 72
    assert redis.ttls["inunguis:ti:abuseipdb:ip:185.220.101.1"] == 86400
    assert redis.ttls["inunguis:ti:virustotal:ip:185.220.101.1"] == 86400
    assert redis.ttls["inunguis:ti:greynoise:ip:185.220.101.1"] == 86400

    # Second call MUST hit Redis and execute zero outbound HTTP requests.
    second = await service.enrich_iocs([(EntityType.IP, "185.220.101.1")])
    assert len(http_calls) == 3
    assert second["bonus_score"] == 20
    assert second["iocs"][0]["providers"]["abuseipdb"]["cached"] is True
    assert second["iocs"][0]["providers"]["virustotal"]["cached"] is True
    assert second["iocs"][0]["providers"]["greynoise"]["cached"] is True


async def test_threat_intel_timeout_and_429_resilience() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "abuseipdb.com" in url:
            return httpx.Response(429, json={"errors": [{"detail": "Rate limit exceeded"}]})
        if "virustotal.com" in url:
            raise httpx.ReadTimeout("VirusTotal request timed out")
        if "greynoise.io" in url:
            return httpx.Response(
                200,
                json={
                    "noise": False,
                    "riot": True,
                    "classification": "benign",
                    "name": "Cloudflare",
                },
            )
        return httpx.Response(500)

    redis = _MemoryRedis()
    service = ThreatIntelService(
        _ti_settings(),
        redis_client=redis,  # type: ignore[arg-type]
        transport=httpx.MockTransport(handler),
    )

    result = await service.enrich_iocs([(EntityType.IP, "1.1.1.1")])
    ioc = result["iocs"][0]
    assert ioc["providers"]["abuseipdb"]["status"] == "rate_limited"
    assert ioc["providers"]["virustotal"]["status"] == "error"
    assert ioc["providers"]["greynoise"]["riot"] is True
    assert ioc["verdict"] == "benign"
    assert result["bonus_score"] == 0
    # Transient failures (429 / timeout) must never pollute cache.
    assert "inunguis:ti:abuseipdb:ip:1.1.1.1" not in redis.store
    assert "inunguis:ti:virustotal:ip:1.1.1.1" not in redis.store
    assert "inunguis:ti:greynoise:ip:1.1.1.1" in redis.store


async def test_threat_intel_bonus_applies_to_risk_score_with_cap_100() -> None:
    # Direct formula check
    risk_service = RiskScoreService()
    capped = risk_service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.CRITICAL,
            asset_tiers=(CriticalityTier.TIER_0,),
            distinct_tools_count=2,
            enrichment_bonus_score=20,
        )
    )
    assert capped.risk_score == 100
    assert capped.enrichment_bonus_score == 20

    # End-to-end AlertEnrichmentService update on an alert
    alert_id = uuid.uuid4()
    now = datetime.now(tz=UTC)
    alert = SimpleNamespace(
        id=alert_id,
        base_severity_score=40,
        asset_criticality_score=18,
        correlation_bonus_score=0,
        historical_factor_score=0,
        enrichment_bonus_score=0,
        enrichment_context={},
        risk_score=58,
        spike_detected=False,
    )
    entities = [
        (SimpleNamespace(entity_type=EntityType.IP.value, entity_value="45.155.205.9"), "src")
    ]

    class _DummySession:
        committed = False

        async def commit(self) -> None:
            self.committed = True

        async def flush(self) -> None:
            return None

    class _DummyRepo:
        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return alert if requested_id == alert_id else None

        async def get_entities_for_alert(self, _alert_id: uuid.UUID) -> list[tuple[Any, str]]:
            return entities

    class _DummyAudit:
        def __init__(self) -> None:
            self.events: list[dict[str, Any]] = []

        async def record_event(self, **kwargs: Any) -> None:
            self.events.append(kwargs)

    def ti_handler(request: httpx.Request) -> httpx.Response:
        if "abuseipdb.com" in str(request.url):
            return httpx.Response(
                200,
                json={"data": {"abuseConfidenceScore": 88, "totalReports": 12}},
            )
        if "virustotal.com" in str(request.url):
            return httpx.Response(
                200,
                json={"data": {"attributes": {"last_analysis_stats": {"malicious": 5}}}},
            )
        return httpx.Response(404)

    settings = _ti_settings()
    ti_svc = ThreatIntelService(settings, transport=httpx.MockTransport(ti_handler))
    enrichment = AlertEnrichmentService(
        _DummySession(),  # type: ignore[arg-type]
        settings,
        threat_intel_service=ti_svc,
    )
    enrichment._repo = _DummyRepo()  # type: ignore[assignment]
    dummy_audit = _DummyAudit()
    enrichment._audit_service = dummy_audit  # type: ignore[assignment]

    outcome = await enrichment.enrich_alert(alert_id, commit=True)
    assert outcome.risk_score_before == 58
    assert outcome.enrichment_bonus_score == 20
    assert outcome.risk_score_after == 78
    assert alert.risk_score == 78
    assert alert.enrichment_bonus_score == 20
    assert alert.enrichment_context["threat_intel"]["bonus_score"] == 20
    assert dummy_audit.events[0]["action"] == "alert.enrichment.run"
    assert now <= datetime.now(tz=UTC)


async def test_enrich_endpoint_returns_503_unconfigured_and_404_missing() -> None:
    app_no_db = create_app(settings=Settings(_env_file=None, app_env="test", database_url=None))
    async with AsyncClient(
        transport=ASGITransport(app=app_no_db),
        base_url="http://test",
    ) as client:
        resp_503 = await client.post(f"/api/v1/alerts/{uuid.uuid4()}/enrich")
    assert resp_503.status_code == 503

    class _FakeSession:
        pass

    class _FakeDb:
        is_configured = True

        async def get_session(self) -> Any:
            yield _FakeSession()

    class _FakeRedis:
        client = None

    from app.api.v1 import alerts as alerts_api
    from app.core.rbac import AuthenticatedActor
    from app.models.enums import UserRole
    from app.services.triage_service import AlertNotFoundError

    async def fake_actor(*_args: Any, **_kwargs: Any) -> AuthenticatedActor:
        return AuthenticatedActor(
            user_id=uuid.uuid4(),
            username="analyst.n1",
            role=UserRole.SOC_ANALYST_N1,
        )

    async def fake_enrich(self: AlertEnrichmentService, alert_id: uuid.UUID, **_kwargs: Any) -> Any:
        raise AlertNotFoundError(f"Alert {alert_id} not found.")

    mp_app = create_app(settings=_ti_settings())
    mp_app.dependency_overrides[get_db_manager] = lambda: _FakeDb()
    mp_app.dependency_overrides[get_redis_manager] = lambda: _FakeRedis()

    orig_resolve = alerts_api.resolve_actor_for_session
    orig_enrich = AlertEnrichmentService.enrich_alert
    alerts_api.resolve_actor_for_session = fake_actor  # type: ignore[assignment]
    AlertEnrichmentService.enrich_alert = fake_enrich  # type: ignore[method-assign]
    try:
        async with AsyncClient(
            transport=ASGITransport(app=mp_app),
            base_url="http://test",
        ) as client:
            resp_404 = await client.post(f"/api/v1/alerts/{uuid.uuid4()}/enrich")
        assert resp_404.status_code == 404
    finally:
        alerts_api.resolve_actor_for_session = orig_resolve  # type: ignore[assignment]
        AlertEnrichmentService.enrich_alert = orig_enrich  # type: ignore[method-assign]
