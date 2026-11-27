"""Unit and integration tests for Celery worker, beat schedule, reconciliation, and lock."""

import os
import uuid
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.connectors import BaseConnector, QRadarConnector, TrendVisionOneConnector, WazuhConnector
from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.redis import RedisManager
from app.main import create_app
from app.models import (
    Alert,
    AlertStatus,
    AuditActorType,
    AuditLog,
    SourceTool,
    TriageAction,
    TriageHistory,
)
from app.repositories import AlertRepository
from app.services.audit_service import AuditService
from app.services.ingestion_service import IngestionService
from app.workers import celery_app, poll_connectors_task, run_ingestion_cycle
from app.workers.tasks_ingestion import INGESTION_LOCK_KEY

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


def test_celery_app_uses_json_only_and_registers_beat_schedule() -> None:
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert list(celery_app.conf.accept_content) == ["json"]
    assert "pickle" not in celery_app.conf.accept_content
    assert celery_app.conf.timezone == "UTC"
    assert celery_app.conf.task_acks_late is True
    assert "hub_soar.ingestion.poll_connectors" in celery_app.tasks
    schedule = celery_app.conf.beat_schedule
    assert "poll-siem-connectors" in schedule
    assert schedule["poll-siem-connectors"]["task"] == "hub_soar.ingestion.poll_connectors"


async def test_sync_endpoint_returns_403_when_manual_sync_disabled() -> None:
    settings = Settings(_env_file=None, app_env="test", ingestion_manual_sync_enabled=False)
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post("/api/v1/ingestion/sync", json={"mode": "sync"})
    assert resp.status_code == 403


async def test_sync_endpoint_validates_invalid_source_422() -> None:
    settings = Settings(_env_file=None, app_env="test", ingestion_manual_sync_enabled=True)
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/ingestion/sync",
            json={"sources": ["invalid_siem"], "mode": "sync"},
        )
    assert resp.status_code == 422


async def test_sync_endpoint_returns_503_when_db_or_broker_missing() -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=None,
        redis_url=None,
        celery_broker_url=None,
    )
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp_sync = await client.post("/api/v1/ingestion/sync", json={"mode": "sync"})
        resp_async = await client.post("/api/v1/ingestion/sync", json={"mode": "async"})
    assert resp_sync.status_code == 503
    assert resp_async.status_code == 503


async def test_sync_endpoint_async_mode_dispatches_celery_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatched: dict[str, Any] = {}

    def fake_delay(*, sources: list[str] | None = None) -> SimpleNamespace:
        dispatched["sources"] = sources
        return SimpleNamespace(id="celery-task-12345")

    monkeypatch.setattr(poll_connectors_task, "delay", fake_delay)

    settings = Settings(
        _env_file=None,
        app_env="test",
        redis_url=SecretStr("redis://:pass@127.0.0.1:6379/0"),
    )
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post(
            "/api/v1/ingestion/sync",
            json={"sources": ["qradar", "wazuh"], "mode": "async"},
        )

    assert resp.status_code == 202
    payload = resp.json()
    assert payload["mode"] == "async"
    assert payload["task_id"] == "celery-task-12345"
    assert dispatched["sources"] == ["qradar", "wazuh"]


class _DummySession:
    """Minimal AsyncSession stub for fault-isolation and reconciliation unit testing."""

    def __init__(self) -> None:
        self.committed = 0
        self.rolled_back = 0

    async def commit(self) -> None:
        self.committed += 1

    async def rollback(self) -> None:
        self.rolled_back += 1


async def test_ingestion_service_isolates_connector_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        _env_file=None,
        ingestion_mock_mode=False,
        qradar_base_url="https://qradar.corp.local",
        qradar_sec_token=SecretStr("tok"),
        trend_v1_base_url="https://xdr.corp.local",
        trend_v1_api_token=SecretStr("tok"),
        wazuh_indexer_url="https://wazuh.corp.local:9200",
        wazuh_indexer_user="reader",
        wazuh_indexer_password=SecretStr("pass"),
    )

    failing_qradar = QRadarConnector(
        settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(500)),
        retry_attempts=1,
        retry_base_wait=0.0,
    )
    ok_trend = TrendVisionOneConnector(
        settings,
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "WB-ISO-1",
                            "model": "Isolated Alert",
                            "description": "Trend works even if QRadar fails",
                            "severity": "medium",
                            "createdDateTime": "2026-11-24T15:00:00Z",
                        }
                    ]
                },
            )
        ),
    )
    ok_wazuh = WazuhConnector(
        settings,
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, json={"hits": {"hits": []}})
        ),
    )

    connectors: list[BaseConnector] = [failing_qradar, ok_trend, ok_wazuh]
    service = IngestionService(
        session=cast(AsyncSession, _DummySession()),
        settings=settings,
        connectors=connectors,
    )

    async def fake_ingest(_self: AlertRepository, _payload: Any) -> SimpleNamespace:
        return SimpleNamespace(created=True)

    async def fake_active(_self: AlertRepository, _source: SourceTool) -> list[Alert]:
        return []

    monkeypatch.setattr(AlertRepository, "ingest_alert", fake_ingest)
    monkeypatch.setattr(AlertRepository, "list_active_alerts_for_source", fake_active)

    result = await service.sync()

    assert result.total_fetched == 1
    assert result.total_created == 1
    assert result.total_auto_closed == 0
    by_tool = {s.source_tool: s for s in result.sources}
    assert by_tool[SourceTool.QRADAR].status == "error"
    assert by_tool[SourceTool.TREND_VISION_ONE].status == "ok"
    assert by_tool[SourceTool.TREND_VISION_ONE].created == 1
    assert by_tool[SourceTool.WAZUH].status == "ok"


async def test_ingestion_skips_unconfigured_sources_cleanly() -> None:
    settings = Settings(
        _env_file=None,
        ingestion_mock_mode=False,
        qradar_base_url="https://qradar.corp.local",
        qradar_sec_token=SecretStr("real-token"),
        trend_v1_base_url="https://api.xdr.trendmicro.com",
        trend_v1_api_token=SecretStr("CHANGE_ME_TREND_V1_TOKEN"),
        wazuh_indexer_url="https://wazuh-indexer.corp.example:9200",
        wazuh_indexer_user="hub_soar_reader",
        wazuh_indexer_password=SecretStr("CHANGE_ME_WAZUH_PASSWORD"),
    )
    qradar = QRadarConnector(
        settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    trend = TrendVisionOneConnector(settings)
    wazuh = WazuhConnector(settings)

    session = _DummySession()
    service = IngestionService(
        session=cast(AsyncSession, session),
        settings=settings,
        connectors=[qradar, trend, wazuh],
    )

    # Empty remote list with no local alerts should succeed cleanly without skipping qradar.
    async def no_active(_self: AlertRepository, _source: SourceTool) -> list[Alert]:
        return []

    # Monkeypatch repo lookup locally via instance
    service._repo.list_active_alerts_for_source = lambda _src: no_active(service._repo, _src)  # type: ignore[method-assign]

    result = await service.sync()
    by_tool = {s.source_tool: s for s in result.sources}
    assert by_tool[SourceTool.QRADAR].status == "ok"
    assert by_tool[SourceTool.TREND_VISION_ONE].status == "skipped"
    assert by_tool[SourceTool.WAZUH].status == "skipped"
    assert session.rolled_back == 0


async def test_reconciliation_closes_stale_alert_and_records_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        _env_file=None,
        ingestion_mock_mode=False,
        qradar_base_url="https://qradar.corp.local",
        qradar_sec_token=SecretStr("real-token"),
    )
    qradar = QRadarConnector(
        settings,
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json=[
                    {
                        "id": 100,
                        "description": "Still Open Offense",
                        "severity": 7,
                        "start_time": "2026-11-24T15:00:00Z",
                    }
                ],
            )
        ),
    )

    stale_alert = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.QRADAR.value,
        external_alert_id="QR-OFF-999",
        status=AlertStatus.OPEN.value,
        queue_type="triage",
        closed_at=None,
    )
    open_alert = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.QRADAR.value,
        external_alert_id="QR-OFF-100",
        status=AlertStatus.OPEN.value,
        queue_type="triage",
        closed_at=None,
    )
    reconciler_id = uuid.uuid4()
    triage_entries: list[dict[str, Any]] = []
    audit_events: list[dict[str, Any]] = []

    async def fake_ingest(_self: AlertRepository, _payload: Any) -> SimpleNamespace:
        return SimpleNamespace(created=False)

    async def fake_active(_self: AlertRepository, _source: SourceTool) -> list[Any]:
        return [open_alert, stale_alert]

    async def fake_reconciler(_self: AlertRepository) -> SimpleNamespace:
        return SimpleNamespace(id=reconciler_id)

    async def fake_add_triage(_self: AlertRepository, **kwargs: Any) -> SimpleNamespace:
        triage_entries.append(kwargs)
        return SimpleNamespace(id=uuid.uuid4())

    async def fake_record_event(_self: AuditService, **kwargs: Any) -> SimpleNamespace:
        audit_events.append(kwargs)
        return SimpleNamespace(id=uuid.uuid4())

    monkeypatch.setattr(AlertRepository, "ingest_alert", fake_ingest)
    monkeypatch.setattr(AlertRepository, "list_active_alerts_for_source", fake_active)
    monkeypatch.setattr(AlertRepository, "get_or_create_system_reconciler", fake_reconciler)
    monkeypatch.setattr(AlertRepository, "add_triage_history", fake_add_triage)
    monkeypatch.setattr(AuditService, "record_event", fake_record_event)

    session = _DummySession()
    service = IngestionService(
        session=cast(AsyncSession, session),
        settings=settings,
        connectors=[qradar],
    )
    result = await service.sync()

    assert result.total_auto_closed == 1
    assert result.sources[0].status == "ok"
    assert result.sources[0].auto_closed == 1
    assert stale_alert.status == AlertStatus.CLOSED.value
    assert stale_alert.closed_at is not None
    assert open_alert.status == AlertStatus.OPEN.value
    assert open_alert.closed_at is None
    assert len(triage_entries) == 1
    assert triage_entries[0]["action"] == TriageAction.CLOSE
    assert triage_entries[0]["justification"] == "Fechado remotamente na origem (qradar)"
    assert len(audit_events) == 1
    assert audit_events[0]["actor_type"] == AuditActorType.WORKER
    assert audit_events[0]["action"] == "alert.reconcile.auto_close"
    assert audit_events[0]["details"]["external_alert_id"] == "QR-OFF-999"
    assert session.committed == 1


async def test_connector_timeout_or_error_never_auto_closes_local_alerts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        _env_file=None,
        ingestion_mock_mode=False,
        qradar_base_url="https://qradar.corp.local",
        qradar_sec_token=SecretStr("real-token"),
    )

    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("QRadar timed out")

    qradar = QRadarConnector(
        settings,
        transport=httpx.MockTransport(timeout_handler),
        retry_attempts=1,
        retry_base_wait=0.0,
    )

    reconcile_called = False

    async def fail_if_called(*_args: Any, **_kwargs: Any) -> list[Any]:
        nonlocal reconcile_called
        reconcile_called = True
        return []

    monkeypatch.setattr(AlertRepository, "list_active_alerts_for_source", fail_if_called)

    session = _DummySession()
    service = IngestionService(
        session=cast(AsyncSession, session),
        settings=settings,
        connectors=[qradar],
    )
    result = await service.sync()

    assert result.total_auto_closed == 0
    assert result.sources[0].status == "error"
    assert result.sources[0].auto_closed == 0
    assert reconcile_called is False
    assert session.rolled_back == 1


class _FakeRedisLockClient:
    """In-memory Redis stub implementing SET NX EX and Lua release eval."""

    def __init__(self, *, prelocked: bool = False) -> None:
        self.store: dict[str, str] = {INGESTION_LOCK_KEY: "other-worker"} if prelocked else {}
        self.set_calls: list[dict[str, Any]] = []
        self.eval_calls: int = 0

    async def set(self, key: str, value: str, *, nx: bool = False, ex: int | None = None) -> bool:
        self.set_calls.append({"key": key, "value": value, "nx": nx, "ex": ex})
        if nx and key in self.store:
            return False
        self.store[key] = value
        return True

    async def eval(self, _script: str, _numkeys: int, key: str, token: str) -> int:
        self.eval_calls += 1
        if self.store.get(key) == token:
            del self.store[key]
            return 1
        return 0


async def test_run_ingestion_cycle_respects_redis_distributed_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sync_calls = 0

    async def fake_sync(_self: IngestionService, *, sources: Any = None) -> Any:
        nonlocal sync_calls
        sync_calls += 1
        from app.schemas.ingestion import SyncResponse

        return SyncResponse(mode="sync", mock_mode=True, total_fetched=2, total_created=1)

    async def fake_get_session(_self: DatabaseManager) -> AsyncIterator[AsyncSession]:
        yield cast(AsyncSession, _DummySession())

    async def fake_dispose(_self: DatabaseManager) -> None:
        return None

    async def fake_close(_self: RedisManager) -> None:
        return None

    monkeypatch.setattr(IngestionService, "sync", fake_sync)
    monkeypatch.setattr(DatabaseManager, "is_configured", property(lambda _self: True))
    monkeypatch.setattr(DatabaseManager, "get_session", fake_get_session)
    monkeypatch.setattr(DatabaseManager, "dispose", fake_dispose)
    monkeypatch.setattr(RedisManager, "close", fake_close)

    settings = Settings(
        _env_file=None,
        ingestion_mock_mode=True,
        ingestion_poll_interval_seconds=30,
        ingestion_lock_ttl_seconds=180,
        database_url=SecretStr("postgresql+asyncpg://u:p@localhost:5432/db"),
        redis_url=SecretStr("redis://:pass@localhost:6379/0"),
    )

    # 1. Lock already held -> skips cleanly without invoking IngestionService.sync
    locked_redis = _FakeRedisLockClient(prelocked=True)
    monkeypatch.setattr(RedisManager, "client", property(lambda _self: locked_redis))
    res_skipped = await run_ingestion_cycle(settings=settings)
    assert res_skipped.skipped_due_to_lock is True
    assert sync_calls == 0
    assert locked_redis.eval_calls == 0

    # 2. Lock free -> acquires with NX + TTL >= 180, runs sync, and releases atomically
    free_redis = _FakeRedisLockClient(prelocked=False)
    monkeypatch.setattr(RedisManager, "client", property(lambda _self: free_redis))
    res_ok = await run_ingestion_cycle(settings=settings)
    assert res_ok.skipped_due_to_lock is False
    assert sync_calls == 1
    assert free_redis.set_calls[0]["key"] == INGESTION_LOCK_KEY
    assert free_redis.set_calls[0]["nx"] is True
    assert free_redis.set_calls[0]["ex"] >= 180
    assert free_redis.eval_calls == 1
    assert INGESTION_LOCK_KEY not in free_redis.store


_TRUNCATE_SQL = (
    "TRUNCATE TABLE audit_logs, triage_history, alert_entities, alerts, entities CASCADE"
)


@pytest.fixture
async def clean_db() -> AsyncIterator[None]:
    """Reset alert tables around live PostgreSQL integration tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    async with engine.begin() as conn:
        await conn.run_sync(lambda sync_conn: sync_conn.exec_driver_sql(_TRUNCATE_SQL))
    try:
        yield
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(lambda sync_conn: sync_conn.exec_driver_sql(_TRUNCATE_SQL))
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_sync_endpoint_mock_mode_ingests_and_deduplicates_in_postgres(
    clean_db: None,
) -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        ingestion_mock_mode=True,
        ingestion_manual_sync_enabled=True,
        database_url=SecretStr(_DATABASE_URL),
    )
    app = create_app(settings=settings)

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            first = await client.post("/api/v1/ingestion/sync", json={"mode": "sync"})
            second = await client.post("/api/v1/ingestion/sync", json={"mode": "sync"})

        assert first.status_code == 200
        p1 = first.json()
        assert p1["mock_mode"] is True
        assert p1["total_fetched"] == 6
        assert p1["total_created"] == 6
        assert p1["total_deduplicated"] == 0
        assert p1["total_auto_closed"] == 0

        assert second.status_code == 200
        p2 = second.json()
        assert p2["total_fetched"] == 6
        assert p2["total_created"] == 0
        assert p2["total_deduplicated"] == 6

        engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
        async with AsyncSession(engine) as session:
            count = await session.scalar(select(func.count()).select_from(Alert))
            assert count == 6
        await engine.dispose()
    finally:
        await app.state.db_manager.dispose()
        await app.state.redis_manager.close()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_reconciliation_persists_closure_history_and_audit_in_postgres(
    clean_db: None,
) -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        ingestion_mock_mode=False,
        qradar_base_url="https://qradar.corp.local",
        qradar_sec_token=SecretStr("live-token"),
        database_url=SecretStr(_DATABASE_URL),
    )

    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    async with AsyncSession(engine, expire_on_commit=False) as session:
        # Cycle 1: QRadar returns two open offenses (101 and 102)
        qradar_cycle1 = QRadarConnector(
            settings,
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    json=[
                        {
                            "id": 101,
                            "description": "Open Offense 101",
                            "severity": 8,
                            "start_time": "2026-11-24T15:00:00Z",
                        },
                        {
                            "id": 102,
                            "description": "Closed Remotely Later 102",
                            "severity": 6,
                            "start_time": "2026-11-24T15:01:00Z",
                        },
                    ],
                )
            ),
        )
        res1 = await IngestionService(
            session=session, settings=settings, connectors=[qradar_cycle1]
        ).sync()
        assert res1.total_created == 2
        assert res1.total_auto_closed == 0

        # Cycle 2: QRadar returns only 101 -> 102 must be auto-closed + audited
        qradar_cycle2 = QRadarConnector(
            settings,
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    json=[
                        {
                            "id": 101,
                            "description": "Open Offense 101",
                            "severity": 8,
                            "start_time": "2026-11-24T15:00:00Z",
                        }
                    ],
                )
            ),
        )
        res2 = await IngestionService(
            session=session, settings=settings, connectors=[qradar_cycle2]
        ).sync()
        assert res2.total_auto_closed == 1

        row_102 = (
            await session.execute(select(Alert).where(Alert.external_alert_id == "QR-OFF-102"))
        ).scalar_one()
        assert row_102.status == AlertStatus.CLOSED.value
        assert row_102.closed_at is not None

        hist = (
            await session.execute(
                select(TriageHistory).where(TriageHistory.alert_id == row_102.id)
            )
        ).scalar_one()
        assert hist.justification == "Fechado remotamente na origem (qradar)"

        audit = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target_id == str(row_102.id),
                    AuditLog.action == "alert.reconcile.auto_close",
                )
            )
        ).scalar_one()
        assert audit.details["external_alert_id"] == "QR-OFF-102"
    await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_run_ingestion_cycle_worker_helper_persists_mock_alerts(
    clean_db: None,
) -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        ingestion_mock_mode=True,
        database_url=SecretStr(_DATABASE_URL),
    )
    summary = await run_ingestion_cycle(sources=[SourceTool.QRADAR], settings=settings)
    assert summary.total_fetched == 2
    assert summary.total_created == 2
    assert len(summary.sources) == 1
    assert summary.sources[0].source_tool == SourceTool.QRADAR
