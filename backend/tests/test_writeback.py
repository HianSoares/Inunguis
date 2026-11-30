"""Unit tests for bidirectional write-back (QRadar, Trend V1, fail-safe TriageService)."""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.health import get_db_manager, get_redis_manager
from app.connectors import QRadarConnector, TrendVisionOneConnector, WritebackResult
from app.core.config import Settings
from app.main import create_app
from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.schemas.alert import CloseAlertRequest, TriageRequest
from app.services.triage_service import TriageService


def _qradar_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "ingestion_mock_mode": False,
        "writeback_enabled": True,
        "writeback_timeout_seconds": 10,
        "qradar_base_url": "https://qradar.corp.local",
        "qradar_sec_token": SecretStr("qradar-test-token-value"),
        "qradar_default_closing_reason_id": 1,
        "qradar_closing_reason_map_json": (
            '{"false_positive": 42, "expected_behavior": 17, "true_positive": 9}'
        ),
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _trend_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "ingestion_mock_mode": False,
        "writeback_enabled": True,
        "writeback_timeout_seconds": 10,
        "trend_v1_base_url": "https://api.xdr.trendmicro.com",
        "trend_v1_api_token": SecretStr("trend-v1-test-token-value"),
    }
    defaults.update(overrides)
    return Settings(**defaults)


async def test_qradar_close_remote_alert_success_and_reason_mapping() -> None:
    captured_requests: list[tuple[str, str, dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        query = {k: v[0] for k, v in parse_qs(request.url.query.decode()).items()}
        captured_requests.append((request.method, request.url.path, query))
        if request.url.path == "/api/siem/offenses/91368":
            return httpx.Response(200, json={"id": 91368, "status": "CLOSED"})
        if request.url.path == "/api/siem/offenses/91368/notes":
            return httpx.Response(201, json={"id": 5001})
        return httpx.Response(404)

    connector = QRadarConnector(
        _qradar_settings(),
        transport=httpx.MockTransport(handler),
        retry_attempts=1,
    )
    assert connector.supports_writeback is True

    result = await connector.close_remote_alert(
        external_alert_id="QR-OFF-91368",
        resolution="false_positive",
        reason="Atividade administrativa validada pelo time de infraestrutura.",
        analyst="analista.n2",
    )

    assert result.status == "success"
    assert result.source_tool == SourceTool.QRADAR
    assert result.http_status == 200
    assert captured_requests[0] == (
        "POST",
        "/api/siem/offenses/91368",
        {"status": "CLOSED", "closing_reason_id": "42"},
    )
    assert captured_requests[1][0] == "POST"
    assert captured_requests[1][1] == "/api/siem/offenses/91368/notes"
    assert "[Inunguis SOAR] Fechado por analista.n2 (false_positive)" in (
        captured_requests[1][2]["note_text"]
    )

    # Confirm expected_behavior fallback mapping for benign_expected
    captured_requests.clear()
    benign_result = await connector.close_remote_alert(
        external_alert_id="91368",
        resolution="benign_expected",
        reason="Comportamento esperado de scanner autorizado.",
        analyst="analista.n1",
    )
    assert benign_result.status == "success"
    assert captured_requests[0][2]["closing_reason_id"] == "17"


async def test_qradar_close_remote_alert_http_403_returns_failed() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "Forbidden"})

    connector = QRadarConnector(
        _qradar_settings(),
        transport=httpx.MockTransport(handler),
        retry_attempts=1,
    )
    result = await connector.close_remote_alert(
        external_alert_id="QR-OFF-91368",
        resolution="true_positive",
        reason="Bloqueio testado sem permissao de escrita no token.",
        analyst="analista.n2",
    )
    assert result.status == "failed"
    assert result.http_status == 403
    assert result.source_tool == SourceTool.QRADAR


@pytest.mark.parametrize(
    ("resolution", "expected_investigation_status"),
    [
        ("true_positive", "True Positive"),
        ("false_positive", "False Positive"),
        ("benign_expected", "Benign True Positive"),
    ],
)
async def test_trend_v1_close_remote_alert_patch_mappings(
    resolution: str,
    expected_investigation_status: str,
) -> None:
    captured: list[tuple[str, str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.method, request.url.raw_path.decode(), request.content))
        return httpx.Response(204)

    connector = TrendVisionOneConnector(
        _trend_settings(),
        transport=httpx.MockTransport(handler),
        retry_attempts=1,
    )
    assert connector.supports_writeback is True

    result = await connector.close_remote_alert(
        external_alert_id="WB-2026/001",
        resolution=resolution,
        reason="Fechamento validado no fluxo de triagem.",
        analyst="analista.n2",
    )

    assert result.status == "success"
    assert result.http_status == 204
    assert captured[0][0] == "PATCH"
    assert captured[0][1] == "/v3.0/workbench/alerts/WB-2026%2F001"
    import json

    body = json.loads(captured[0][2].decode("utf-8"))
    assert body == {
        "status": "Closed",
        "investigationStatus": expected_investigation_status,
    }


async def test_triage_service_writeback_fail_safe_on_403_preserves_local_close_and_audits() -> None:
    now = datetime.now(tz=UTC)
    alert_id = uuid.uuid4()
    analyst_id = uuid.uuid4()

    alert = SimpleNamespace(
        id=alert_id,
        source_tool=SourceTool.QRADAR.value,
        external_alert_id="QR-OFF-91368",
        rule_id="QR-RULE-10",
        fingerprint_hash="a" * 64,
        title="Suspicious lateral SMB movement",
        description="Outbound SMB scan detected.",
        category="Lateral Movement",
        severity=AlertSeverity.HIGH.value,
        base_severity_score=70,
        asset_criticality_score=10,
        correlation_bonus_score=0,
        historical_factor_score=0,
        risk_score=80,
        queue_type=QueueType.TRIAGE.value,
        status=AlertStatus.OPEN.value,
        spike_detected=False,
        matched_rule_id=None,
        mitre_tactics=["TA0008"],
        mitre_techniques=["T1021.002"],
        normalized_ocsf={"activity_id": 1},
        raw_payload={"id": 91368},
        event_timestamp=now,
        ingested_at=now,
        closed_at=None,
    )
    analyst = SimpleNamespace(id=analyst_id, username="soc.analyst.n2")

    call_log: list[str] = []
    history_entries: list[SimpleNamespace] = []
    audit_events: list[dict[str, Any]] = []

    class _DummySession:
        async def commit(self) -> None:
            call_log.append(f"commit:{alert.status}")

    class _DummyRepo:
        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return alert if requested_id == alert_id else None

        async def get_user_by_id(self, requested_id: uuid.UUID) -> Any:
            return analyst if requested_id == analyst_id else None

        async def get_or_create_bootstrap_analyst(self) -> Any:
            return analyst

        async def add_triage_history(self, **kwargs: Any) -> SimpleNamespace:
            entry = SimpleNamespace(
                id=uuid.uuid4(),
                alert_id=kwargs["alert_id"],
                incident_id=None,
                analyst_id=kwargs["analyst_id"],
                action=kwargs["action"].value,
                classification=(
                    kwargs["classification"].value
                    if kwargs["classification"] is not None
                    else None
                ),
                justification=kwargs["justification"],
                previous_queue=kwargs["previous_queue"].value,
                new_queue=kwargs["new_queue"].value,
                created_at=kwargs["created_at"],
            )
            history_entries.append(entry)
            return entry

        async def get_entities_for_alert(self, _alert_id: uuid.UUID) -> list[tuple[Any, str]]:
            return []

        async def get_triage_history(
            self, _alert_id: uuid.UUID
        ) -> list[tuple[SimpleNamespace, str]]:
            return [(row, analyst.username) for row in history_entries]

    class _DummyRuleRepo:
        async def get_by_id(self, _rule_id: uuid.UUID) -> None:
            return None

    class _DummyAuditService:
        async def record_event(self, **kwargs: Any) -> None:
            audit_events.append(kwargs)

    class _DummyLearning1:
        async def evaluate_candidate_after_closure(self, **_kwargs: Any) -> None:
            return None

    class _DummyLearning2:
        async def reindex_after_closure(self, **_kwargs: Any) -> None:
            return None

    def qradar_403_handler(request: httpx.Request) -> httpx.Response:
        call_log.append(f"connector:{request.method}:{request.url.path}")
        return httpx.Response(403, json={"message": "Forbidden"})

    settings = _qradar_settings(writeback_enabled=True, ingestion_mock_mode=False)
    qradar = QRadarConnector(
        settings,
        transport=httpx.MockTransport(qradar_403_handler),
        retry_attempts=1,
    )
    service = TriageService(
        _DummySession(),  # type: ignore[arg-type]
        settings=settings,
        connectors=[qradar],
    )
    service._repo = _DummyRepo()  # type: ignore[assignment]
    service._rule_repo = _DummyRuleRepo()  # type: ignore[assignment]
    service._audit_service = _DummyAuditService()  # type: ignore[assignment]
    service._learning_layer1 = _DummyLearning1()  # type: ignore[assignment]
    service._learning_layer2 = _DummyLearning2()  # type: ignore[assignment]

    response = await service.triage_alert(
        alert_id,
        TriageRequest(
            action=TriageAction.CLOSE,
            classification=TriageClassification.FALSE_POSITIVE,
            justification="Falso positivo comprovado pelo time de engenharia.",
            analyst_id=analyst_id,
            sync_to_source=True,
        ),
        source_ip="10.0.0.5",
        correlation_id="corr-wb-403",
    )

    # Local commit MUST execute BEFORE remote QRadar write-back call.
    assert call_log[0] == "commit:closed"
    assert call_log[1] == "connector:POST:/api/siem/offenses/91368"
    assert call_log[2] == "commit:closed"

    assert response.alert.status == AlertStatus.CLOSED
    assert response.alert.closed_at is not None
    assert response.writeback_result is not None
    assert response.writeback_result.status == "failed"
    assert response.writeback_result.http_status == 403
    assert response.writeback_result.source_tool == SourceTool.QRADAR

    assert any("[Write-back failed HTTP 403]" in item.justification for item in history_entries)
    writeback_audits = [evt for evt in audit_events if evt["action"] == "alert.writeback.close"]
    assert len(writeback_audits) == 1
    assert writeback_audits[0]["details"]["status"] == "failed"
    assert writeback_audits[0]["details"]["http_status"] == 403
    assert any(evt["action"] == "alert.triage.close" for evt in audit_events)


async def test_triage_service_writeback_skipped_when_flag_disabled() -> None:
    now = datetime.now(tz=UTC)
    alert_id = uuid.uuid4()
    analyst_id = uuid.uuid4()

    alert = SimpleNamespace(
        id=alert_id,
        source_tool=SourceTool.QRADAR.value,
        external_alert_id="QR-OFF-91368",
        rule_id="QR-RULE-10",
        fingerprint_hash="b" * 64,
        title="Local-only close check",
        description="Should not call QRadar when writeback is disabled.",
        category="Malware",
        severity=AlertSeverity.MEDIUM.value,
        base_severity_score=50,
        asset_criticality_score=0,
        correlation_bonus_score=0,
        historical_factor_score=0,
        risk_score=50,
        queue_type=QueueType.TRIAGE.value,
        status=AlertStatus.OPEN.value,
        spike_detected=False,
        matched_rule_id=None,
        mitre_tactics=[],
        mitre_techniques=[],
        normalized_ocsf={},
        raw_payload={},
        event_timestamp=now,
        ingested_at=now,
        closed_at=None,
    )
    analyst = SimpleNamespace(id=analyst_id, username="soc.analyst.n1")
    history_entries: list[SimpleNamespace] = []

    class _DummySession:
        async def commit(self) -> None:
            return None

    class _DummyRepo:
        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return alert if requested_id == alert_id else None

        async def get_user_by_id(self, requested_id: uuid.UUID) -> Any:
            return analyst if requested_id == analyst_id else None

        async def get_or_create_bootstrap_analyst(self) -> Any:
            return analyst

        async def add_triage_history(self, **kwargs: Any) -> SimpleNamespace:
            entry = SimpleNamespace(
                id=uuid.uuid4(),
                alert_id=kwargs["alert_id"],
                incident_id=None,
                analyst_id=kwargs["analyst_id"],
                action=kwargs["action"].value,
                classification=(
                    kwargs["classification"].value
                    if kwargs["classification"] is not None
                    else None
                ),
                justification=kwargs["justification"],
                previous_queue=kwargs["previous_queue"].value,
                new_queue=kwargs["new_queue"].value,
                created_at=kwargs["created_at"],
            )
            history_entries.append(entry)
            return entry

        async def get_entities_for_alert(self, _alert_id: uuid.UUID) -> list[tuple[Any, str]]:
            return []

        async def get_triage_history(
            self, _alert_id: uuid.UUID
        ) -> list[tuple[SimpleNamespace, str]]:
            return [(row, analyst.username) for row in history_entries]

    class _DummyRuleRepo:
        async def get_by_id(self, _rule_id: uuid.UUID) -> None:
            return None

    class _DummyAuditService:
        async def record_event(self, **_kwargs: Any) -> None:
            return None

    class _DummyLearning1:
        async def evaluate_candidate_after_closure(self, **_kwargs: Any) -> None:
            return None

    class _DummyLearning2:
        async def reindex_after_closure(self, **_kwargs: Any) -> None:
            return None

    class _ForbiddenConnector:
        source_tool = SourceTool.QRADAR
        supports_writeback = True

        def is_configured(self) -> bool:
            return True

        async def close_remote_alert(self, **_kwargs: Any) -> WritebackResult:
            raise AssertionError("Connector must not be called when WRITEBACK_ENABLED=false")

    connectors: Sequence[Any] = [_ForbiddenConnector()]
    settings = _qradar_settings(writeback_enabled=False, ingestion_mock_mode=False)
    service = TriageService(
        _DummySession(),  # type: ignore[arg-type]
        settings=settings,
        connectors=connectors,
    )
    service._repo = _DummyRepo()  # type: ignore[assignment]
    service._rule_repo = _DummyRuleRepo()  # type: ignore[assignment]
    service._audit_service = _DummyAuditService()  # type: ignore[assignment]
    service._learning_layer1 = _DummyLearning1()  # type: ignore[assignment]
    service._learning_layer2 = _DummyLearning2()  # type: ignore[assignment]

    response = await service.triage_alert(
        alert_id,
        TriageRequest(
            action=TriageAction.CLOSE,
            classification=TriageClassification.TRUE_POSITIVE,
            justification="Incidente confirmado e contido internamente.",
            analyst_id=analyst_id,
            sync_to_source=True,
        ),
    )
    assert response.alert.status == AlertStatus.CLOSED
    assert response.writeback_result is not None
    assert response.writeback_result.status == "skipped"
    assert "WRITEBACK_ENABLED=false" in response.writeback_result.detail


async def test_health_ready_exposes_feature_flags_and_close_validates_422() -> None:
    class _ReadyChecker:
        async def ping(self, timeout_seconds: float) -> bool:
            _ = timeout_seconds
            return True

    settings = Settings(
        _env_file=None,
        app_env="test",
        writeback_enabled=True,
        notifications_enabled=True,
    )
    app = create_app(settings=settings)
    app.dependency_overrides[get_db_manager] = lambda: _ReadyChecker()
    app.dependency_overrides[get_redis_manager] = lambda: _ReadyChecker()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        ready_resp = await client.get("/api/v1/health/ready")
        assert ready_resp.status_code == 200
        ready_payload = ready_resp.json()
        assert ready_payload["writeback_enabled"] is True
        assert ready_payload["notifications_enabled"] is True

        close_invalid = await client.post(
            f"/api/v1/alerts/{uuid.uuid4()}/close",
            json={
                "classification": "false_positive",
                "justification": "ok",
                "sync_to_source": True,
            },
        )
        assert close_invalid.status_code == 422

    # Sanity check helper schema default
    req = CloseAlertRequest(
        classification=TriageClassification.TRUE_POSITIVE,
        justification="Valid justification with enough detail.",
    )
    assert req.sync_to_source is False
