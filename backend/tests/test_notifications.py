"""Unit tests for surgical Teams/Telegram notifications, deduplication, and RBAC."""

import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.health import get_db_manager, get_redis_manager
from app.connectors.base import NormalizedAlertInput
from app.core.config import Settings
from app.main import create_app
from app.models.enums import AlertSeverity, AlertStatus, SourceTool
from app.schemas.ocsf import OcsfFindingInfo, OcsfNormalizedPayload
from app.services.correlation import CorrelationResult
from app.services.ingestion_service import IngestionService
from app.services.notification_service import NotificationService


class _MemoryRedis:
    """Minimal async Redis stub supporting atomic SET NX EX semantics."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.ttls: dict[str, int] = {}

    async def set(
        self,
        key: str,
        value: str,
        *,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool | None:
        if nx and key in self.store:
            return None
        self.store[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True


def _notification_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "notifications_enabled": True,
        "notifications_min_severity": "critical",
        "notifications_on_cross_tool_incident": True,
        "teams_webhook_url": SecretStr(
            "https://webhook.corp.local/webhookb2/test-teams-channel"
        ),
        "telegram_bot_token": SecretStr("123456789:FakeTelegramTokenForUnitTests"),
        "telegram_chat_id": "-10099887766",
        "inunguis_public_url": "https://soar.corp.local",
    }
    defaults.update(overrides)
    return Settings(**defaults)


async def test_notification_service_dispatches_critical_alert_to_teams_and_telegram() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    alert_id = str(uuid.uuid4())
    service = NotificationService(
        _notification_settings(),
        redis_client=_MemoryRedis(),  # type: ignore[arg-type]
        transport=httpx.MockTransport(handler),
    )

    result = await service.notify_alert(
        alert_id=alert_id,
        title='Credential Dump <LSASS> via "procdump"',
        severity="critical",
        risk_score=96,
        source_tool="qradar",
        entities=["host:dc01.corp.local", "ip:10.10.1.55"],
    )

    assert result.deduplicated is False
    assert [item.status for item in result.outcomes] == ["sent", "sent"]
    assert len(calls) == 2

    teams_url, teams_body = calls[0]
    assert teams_url == "https://webhook.corp.local/webhookb2/test-teams-channel"
    card = teams_body["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    assert card["version"] == "1.4"
    assert card["actions"][0]["url"] == f"https://soar.corp.local/inbox/{alert_id}"

    tg_url, tg_body = calls[1]
    assert tg_url.startswith("https://api.telegram.org/bot123456789:FakeTelegramTokenForUnitTests/sendMessage")
    assert tg_body["parse_mode"] == "HTML"
    assert tg_body["chat_id"] == "-10099887766"
    assert "&lt;LSASS&gt;" in tg_body["text"]
    assert f"https://soar.corp.local/inbox/{alert_id}" in tg_body["text"]


async def test_notification_service_filters_by_min_severity() -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    critical_only = NotificationService(
        _notification_settings(notifications_min_severity="critical"),
        transport=httpx.MockTransport(handler),
    )
    med_res = await critical_only.notify_alert(
        alert_id="alert-med",
        title="Medium severity alert",
        severity="medium",
        risk_score=55,
        source_tool="qradar",
        entities=[],
    )
    high_res = await critical_only.notify_alert(
        alert_id="alert-high",
        title="High severity alert",
        severity="high",
        risk_score=80,
        source_tool="qradar",
        entities=[],
    )
    assert med_res.outcomes == ()
    assert high_res.outcomes == ()
    assert dispatched == []

    high_or_above = NotificationService(
        _notification_settings(notifications_min_severity="high"),
        transport=httpx.MockTransport(handler),
    )
    high_sent = await high_or_above.notify_alert(
        alert_id="alert-high-2",
        title="High severity alert",
        severity="high",
        risk_score=82,
        source_tool="trend_vision_one",
        entities=[],
    )
    assert len(high_sent.outcomes) == 2
    assert len(dispatched) == 2


async def test_notification_service_redis_dedup_prevents_duplicate_within_24h() -> None:
    http_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200, json={"ok": True})

    redis = _MemoryRedis()
    service = NotificationService(
        _notification_settings(),
        redis_client=redis,  # type: ignore[arg-type]
        transport=httpx.MockTransport(handler),
    )

    first = await service.notify_alert(
        alert_id="dedup-001",
        title="Critical alert",
        severity="critical",
        risk_score=92,
        source_tool="qradar",
        entities=["ip:192.168.10.20"],
    )
    second = await service.notify_alert(
        alert_id="dedup-001",
        title="Critical alert",
        severity="critical",
        risk_score=92,
        source_tool="qradar",
        entities=["ip:192.168.10.20"],
    )

    assert first.deduplicated is False
    assert second.deduplicated is True
    assert second.outcomes == ()
    assert http_calls == 2
    assert redis.ttls["inunguis:notif:sent:alert:dedup-001"] == 86400


async def test_notification_service_cross_tool_incident_requires_two_distinct_tools() -> None:
    sent_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_bodies.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    service = NotificationService(
        _notification_settings(),
        redis_client=_MemoryRedis(),  # type: ignore[arg-type]
        transport=httpx.MockTransport(handler),
    )

    single_tool = await service.notify_incident(
        incident_id="inc-single",
        title="Single tool grouping",
        risk_score_max=90,
        source_tools=["qradar", "qradar"],
        entities=["host:app01"],
    )
    assert single_tool.outcomes == ()
    assert sent_bodies == []

    cross_tool = await service.notify_incident(
        incident_id="inc-cross",
        title="Cross-tool lateral movement",
        risk_score_max=94,
        source_tools=["qradar", "trend_vision_one"],
        entities=["host:app01", "ip:10.0.5.9"],
    )
    assert [item.status for item in cross_tool.outcomes] == ["sent", "sent"]
    assert sent_bodies[0]["attachments"][0]["content"]["actions"][0]["url"] == (
        "https://soar.corp.local/incidents/inc-cross"
    )
    assert "https://soar.corp.local/incidents/inc-cross" in sent_bodies[1]["text"]


async def test_notification_timeout_is_resilient_and_does_not_fail_ingestion() -> None:
    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Webhook timed out after 5s")

    settings = _notification_settings(ingestion_mock_mode=False)
    notif_service = NotificationService(
        settings,
        transport=httpx.MockTransport(timeout_handler),
    )

    direct = await notif_service.notify_alert(
        alert_id="timeout-alert",
        title="Timeout resilience test",
        severity="critical",
        risk_score=95,
        source_tool="qradar",
        entities=[],
    )
    assert [item.status for item in direct.outcomes] == ["failed", "failed"]

    now = datetime.now(tz=UTC)
    alert_uuid = uuid.uuid4()
    fake_alert = SimpleNamespace(
        id=alert_uuid,
        title="Critical Ingestion Alert",
        severity=AlertSeverity.CRITICAL.value,
        risk_score=95,
        source_tool=SourceTool.QRADAR.value,
        status=AlertStatus.OPEN.value,
    )

    class _DummySession:
        async def commit(self) -> None:
            return None

        async def rollback(self) -> None:
            raise AssertionError("Ingestion commit must not rollback when notification fails")

    class _DummyConnector:
        source_tool = SourceTool.QRADAR
        supports_state_reconciliation = False

        def is_configured(self) -> bool:
            return True

        async def fetch_normalized_alerts(self) -> list[NormalizedAlertInput]:
            return [
                NormalizedAlertInput(
                    source_tool=SourceTool.QRADAR,
                    external_alert_id="QR-OFF-777",
                    rule_id="QR-R1",
                    fingerprint_hash="c" * 64,
                    title="Critical Ingestion Alert",
                    description="Desc",
                    category="Execution",
                    severity=AlertSeverity.CRITICAL,
                    base_severity_score=55,
                    asset_criticality_score=20,
                    risk_score=95,
                    normalized_ocsf=OcsfNormalizedPayload(
                        finding_info=OcsfFindingInfo(
                            uid="QR-OFF-777",
                            title="Critical Ingestion Alert",
                        )
                    ),
                    raw_payload={"id": 777},
                    event_timestamp=now,
                )
            ]

    class _DummyRepo:
        async def ingest_alert(self, _item: NormalizedAlertInput) -> SimpleNamespace:
            return SimpleNamespace(created=True, alert_id=alert_uuid)

        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return fake_alert if requested_id == alert_uuid else None

        async def get_entities_for_alert(self, _id: uuid.UUID) -> list[tuple[Any, str]]:
            return []

    class _DummyCorrelation:
        async def correlate_alert(self, _alert_id: uuid.UUID) -> CorrelationResult:
            return CorrelationResult(
                correlated=False,
                incident_id=None,
                created_incident=False,
                merged_incident_ids=[],
                linked_alert_count=0,
                distinct_tools_count=1,
                correlation_bonus_score=0,
                risk_score_max=95,
            )

    class _NoOpLayer1:
        async def evaluate_alert_by_id(self, _alert_id: uuid.UUID) -> None:
            return None

    class _NoOpLayer2:
        async def evaluate_and_index_ingested_alert(self, _alert_id: uuid.UUID) -> None:
            return None

    ingestion = IngestionService(
        session=_DummySession(),  # type: ignore[arg-type]
        settings=settings,
        connectors=[_DummyConnector()],  # type: ignore[list-item]
        notification_service=notif_service,
    )
    ingestion._repo = _DummyRepo()  # type: ignore[assignment]
    ingestion._correlation_service = _DummyCorrelation()  # type: ignore[assignment]
    ingestion._learning_layer1 = _NoOpLayer1()  # type: ignore[assignment]
    ingestion._learning_layer2 = _NoOpLayer2()  # type: ignore[assignment]

    sync_res = await ingestion.sync(sources=[SourceTool.QRADAR])
    assert sync_res.total_created == 1
    assert sync_res.sources[0].status == "ok"


async def test_notifications_test_endpoint_admin_only_rbac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.api.v1 import notifications as notifications_api
    from app.core.rbac import AuthenticatedActor
    from app.models.enums import UserRole

    class _DummyDbManager:
        is_configured = True

        async def get_session(self) -> Any:
            yield object()

    class _DummyRedisManager:
        client = None

    async def fake_resolve_actor(
        request: Any,
        _session: Any,
        _settings: Settings,
        **_kwargs: Any,
    ) -> AuthenticatedActor:
        role_header = request.headers.get("X-Test-Role", "soc_analyst_n1")
        return AuthenticatedActor(
            user_id=uuid.uuid4(),
            username=f"user.{role_header}",
            role=UserRole(role_header),
            is_jwt_authenticated=True,
            is_explicit_identity=True,
        )

    async def fake_send_test(self: NotificationService, *, requested_by: str) -> tuple[Any, ...]:
        from app.services.notification_service import NotificationChannelOutcome

        return (
            NotificationChannelOutcome(
                channel="teams",
                status="sent",
                detail=f"Tested by {requested_by}",
            ),
            NotificationChannelOutcome(
                channel="telegram",
                status="skipped",
                detail="TELEGRAM_BOT_TOKEN not configured.",
            ),
        )

    monkeypatch.setattr(notifications_api, "resolve_actor_for_session", fake_resolve_actor)
    monkeypatch.setattr(NotificationService, "send_test_notification", fake_send_test)

    app = create_app(settings=_notification_settings())
    app.dependency_overrides[get_db_manager] = lambda: _DummyDbManager()
    app.dependency_overrides[get_redis_manager] = lambda: _DummyRedisManager()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        n1_resp = await client.post(
            "/api/v1/notifications/test",
            headers={"X-Test-Role": "soc_analyst_n1"},
        )
        n2_resp = await client.post(
            "/api/v1/notifications/test",
            headers={"X-Test-Role": "soc_analyst_n2"},
        )
        admin_resp = await client.post(
            "/api/v1/notifications/test",
            headers={"X-Test-Role": "admin"},
        )

    assert n1_resp.status_code == 403
    assert n2_resp.status_code == 403
    assert admin_resp.status_code == 200
    payload = admin_resp.json()
    assert payload["notifications_enabled"] is True
    assert payload["channels"] == [
        {"channel": "teams", "status": "sent", "detail": "Tested by user.admin"},
        {
            "channel": "telegram",
            "status": "skipped",
            "detail": "TELEGRAM_BOT_TOKEN not configured.",
        },
    ]
