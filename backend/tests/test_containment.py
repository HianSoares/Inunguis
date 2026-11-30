"""Unit tests for ContainmentService, anti-auto-DoS, connector HTTP, RBAC, and audit."""

import json
import uuid
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.health import get_db_manager, get_redis_manager
from app.connectors import QRadarConnector, TrendVisionOneConnector
from app.core.config import Settings
from app.main import create_app
from app.models.enums import QueueType, SourceTool, UserRole
from app.schemas.containment import ContainmentActionResponse
from app.services.containment_service import ContainmentService


def _containment_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "ingestion_mock_mode": False,
        "containment_enabled": True,
        "playbooks_enabled": True,
        "playbooks_dry_run": True,
        "qradar_base_url": "https://qradar.corp.local",
        "qradar_sec_token": SecretStr("qradar-containment-token"),
        "qradar_blocklist_reference_set": "Inunguis_Blocked_IPs",
        "trend_v1_base_url": "https://api.xdr.trendmicro.com",
        "trend_v1_api_token": SecretStr("trend-containment-token"),
        "containment_timeout_seconds": 10,
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.mark.parametrize(
    "private_ip",
    ["10.0.0.5", "172.16.4.20", "192.168.1.1", "127.0.0.1", "169.254.169.254"],
)
async def test_qradar_block_ip_anti_auto_dos_blocks_private_ips(private_ip: str) -> None:
    http_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200)

    connector = QRadarConnector(
        _containment_settings(),
        transport=httpx.MockTransport(handler),
        retry_attempts=1,
    )
    res = await connector.block_ip_in_reference_set(
        ip=private_ip,
        reason="Block private IP test",
        analyst="admin",
    )
    assert res.status == "blocked"
    assert http_calls == 0


async def test_qradar_block_ip_and_trend_isolate_http_success() -> None:
    captured_qradar: list[tuple[str, str, dict[str, str]]] = []
    captured_trend: list[tuple[str, str, Any]] = []

    def qradar_handler(request: httpx.Request) -> httpx.Response:
        query = {k: v[0] for k, v in parse_qs(request.url.query.decode()).items()}
        captured_qradar.append((request.method, request.url.path, query))
        return httpx.Response(200, json={"name": "Inunguis_Blocked_IPs"})

    def trend_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_trend.append((request.method, request.url.path, body))
        return httpx.Response(201, json={"status": "submitted"})

    settings = _containment_settings()
    qradar = QRadarConnector(
        settings,
        transport=httpx.MockTransport(qradar_handler),
        retry_attempts=1,
    )
    trend = TrendVisionOneConnector(
        settings,
        transport=httpx.MockTransport(trend_handler),
        retry_attempts=1,
    )

    block_res = await qradar.block_ip_in_reference_set(
        ip="185.220.101.1",
        reason="Active C2 exit node",
        analyst="soc.n2",
    )
    assert block_res.status == "success"
    assert block_res.http_status == 200
    assert captured_qradar[0] == (
        "POST",
        "/api/reference_data/sets/Inunguis_Blocked_IPs",
        {"value": "185.220.101.1", "source": "Inunguis SOAR"},
    )

    iso_res = await trend.isolate_endpoint(
        endpoint="WKSTN-FIN-09",
        reason="Lateral movement containment",
        analyst="soc.n2",
    )
    assert iso_res.status == "success"
    assert iso_res.http_status == 201
    assert captured_trend[0][0] == "POST"
    assert captured_trend[0][1] == "/v3.0/response/endpoints/isolate"
    assert captured_trend[0][2] == [
        {
            "endpointName": "WKSTN-FIN-09",
            "description": "[Inunguis SOAR] soc.n2: Lateral movement containment",
        }
    ]


async def test_containment_service_records_triage_and_audit_on_simulated_and_blocked() -> None:
    alert_id = uuid.uuid4()
    actor_id = uuid.uuid4()
    alert = SimpleNamespace(
        id=alert_id,
        queue_type=QueueType.TRIAGE.value,
    )
    triage_notes: list[dict[str, Any]] = []
    audit_events: list[dict[str, Any]] = []

    class _DummySession:
        committed = 0

        async def commit(self) -> None:
            self.committed += 1

    class _DummyRepo:
        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return alert if requested_id == alert_id else None

        async def add_triage_history(self, **kwargs: Any) -> None:
            triage_notes.append(kwargs)

    class _DummyAudit:
        async def record_event(self, **kwargs: Any) -> None:
            audit_events.append(kwargs)

    class _ForbiddenQRadar:
        source_tool = SourceTool.QRADAR

        def is_configured(self) -> bool:
            raise AssertionError("Must not inspect/call connector when disabled or blocked")

    # 1) Safe simulation when CONTAINMENT_ENABLED=False
    sim_service = ContainmentService(
        _DummySession(),  # type: ignore[arg-type]
        _containment_settings(containment_enabled=False),
        connectors=[_ForbiddenQRadar()],  # type: ignore[list-item]
    )
    sim_service._repo = _DummyRepo()  # type: ignore[assignment]
    sim_service._audit_service = _DummyAudit()  # type: ignore[assignment]

    sim_res = await sim_service.block_ip(
        alert_id,
        ip="45.155.205.9",
        reason="Simulated containment check",
        actor_id=actor_id,
        actor_username="admin.soc",
        source_ip="10.0.0.8",
    )
    assert sim_res.status == "simulated"
    assert sim_res.simulated is True
    assert sim_res.audited is True
    assert "[Contenção block_ip | simulated]" in triage_notes[0]["justification"]
    assert audit_events[0]["action"] == "alert.containment.block_ip"
    assert audit_events[0]["details"]["target"] == "45.155.205.9"

    # 2) Anti-auto-DoS block even when CONTAINMENT_ENABLED=True
    live_service = ContainmentService(
        _DummySession(),  # type: ignore[arg-type]
        _containment_settings(containment_enabled=True),
        connectors=[_ForbiddenQRadar()],  # type: ignore[list-item]
    )
    live_service._repo = _DummyRepo()  # type: ignore[assignment]
    live_service._audit_service = _DummyAudit()  # type: ignore[assignment]

    blocked_res = await live_service.block_ip(
        alert_id,
        ip="192.168.10.25",
        reason="Attempting private IP block",
        actor_id=actor_id,
        actor_username="admin.soc",
    )
    assert blocked_res.status == "blocked"
    assert len(audit_events) == 2
    assert audit_events[1]["details"]["status"] == "blocked"


async def test_containment_endpoints_validate_422_and_enforce_rbac_403() -> None:
    from app.api.v1 import containment as containment_api
    from app.core.rbac import AuthenticatedActor

    class _FakeDb:
        is_configured = True

        async def ping(self, timeout_seconds: float = 3.0) -> bool:
            _ = timeout_seconds
            return True

        async def get_session(self) -> Any:
            yield object()

    class _FakeRedis:
        client = None

        async def ping(self, timeout_seconds: float = 3.0) -> bool:
            _ = timeout_seconds
            return True

    async def fake_actor(
        request: Any,
        *_args: Any,
        **_kwargs: Any,
    ) -> AuthenticatedActor:
        role_val = request.headers.get("X-Test-Role", "soc_analyst_n1")
        return AuthenticatedActor(
            user_id=uuid.uuid4(),
            username=f"user.{role_val}",
            role=UserRole(role_val),
            is_explicit_identity=True,
        )

    async def fake_block(
        self: ContainmentService,
        _alert_id: uuid.UUID,
        *,
        ip: str,
        **_kwargs: Any,
    ) -> ContainmentActionResponse:
        _ = self
        return ContainmentActionResponse(
            status="simulated",
            action="block_ip",
            source_tool=SourceTool.QRADAR,
            target=ip,
            http_status=None,
            detail="Simulated OK",
            simulated=True,
            audited=True,
        )

    app = create_app(settings=_containment_settings(containment_enabled=False))
    app.dependency_overrides[get_db_manager] = lambda: _FakeDb()
    app.dependency_overrides[get_redis_manager] = lambda: _FakeRedis()

    orig_actor = containment_api.resolve_actor_for_session
    orig_block = ContainmentService.block_ip
    containment_api.resolve_actor_for_session = fake_actor  # type: ignore[assignment]
    ContainmentService.block_ip = fake_block  # type: ignore[method-assign]
    try:
        alert_uuid = uuid.uuid4()
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # confirm=False rejected with 422
            bad_confirm = await client.post(
                f"/api/v1/alerts/{alert_uuid}/contain/block-ip",
                json={"ip": "8.8.8.8", "reason": "Confirmed C2 traffic", "confirm": False},
                headers={"X-Test-Role": "admin"},
            )
            # short reason rejected with 422
            bad_reason = await client.post(
                f"/api/v1/alerts/{alert_uuid}/contain/isolate-endpoint",
                json={"endpoint": "WKSTN-01", "reason": "no", "confirm": True},
                headers={"X-Test-Role": "admin"},
            )
            # N1 blocked by RBAC (403)
            n1_block = await client.post(
                f"/api/v1/alerts/{alert_uuid}/contain/block-ip",
                json={"ip": "8.8.8.8", "reason": "Confirmed C2 traffic", "confirm": True},
                headers={"X-Test-Role": "soc_analyst_n1"},
            )
            n1_isolate = await client.post(
                f"/api/v1/alerts/{alert_uuid}/contain/isolate-endpoint",
                json={"endpoint": "WKSTN-01", "reason": "Malware containment", "confirm": True},
                headers={"X-Test-Role": "soc_analyst_n1"},
            )
            # N2 allowed (200)
            n2_block = await client.post(
                f"/api/v1/alerts/{alert_uuid}/contain/block-ip",
                json={"ip": "8.8.8.8", "reason": "Confirmed C2 traffic", "confirm": True},
                headers={"X-Test-Role": "soc_analyst_n2"},
            )
            ready = await client.get("/api/v1/health/ready")

        assert bad_confirm.status_code == 422
        assert bad_reason.status_code == 422
        assert n1_block.status_code == 403
        assert n1_isolate.status_code == 403
        assert n2_block.status_code == 200
        assert n2_block.json()["simulated"] is True
        ready_json = ready.json()
        assert ready_json["containment_enabled"] is False
        assert ready_json["playbooks_enabled"] is True
    finally:
        containment_api.resolve_actor_for_session = orig_actor  # type: ignore[assignment]
        ContainmentService.block_ip = orig_block  # type: ignore[method-assign]
