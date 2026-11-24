"""Unit and integration tests for Celery worker, beat schedule, and ingestion sync API."""

import os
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
from app.main import create_app
from app.models import Alert, SourceTool
from app.repositories import AlertRepository
from app.services.ingestion_service import IngestionService
from app.workers import celery_app, poll_connectors_task, run_ingestion_cycle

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
    """Minimal AsyncSession stub for fault-isolation unit testing."""

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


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

    monkeypatch.setattr(AlertRepository, "ingest_alert", fake_ingest)

    result = await service.sync()

    assert result.total_fetched == 1
    assert result.total_created == 1
    by_tool = {s.source_tool: s for s in result.sources}
    assert by_tool[SourceTool.QRADAR].status == "error"
    assert by_tool[SourceTool.TREND_VISION_ONE].status == "ok"
    assert by_tool[SourceTool.TREND_VISION_ONE].created == 1
    assert by_tool[SourceTool.WAZUH].status == "ok"


@pytest.fixture
async def clean_db() -> AsyncIterator[None]:
    """Reset alert tables around live PostgreSQL integration tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    async with engine.begin() as conn:
        await conn.run_sync(
            lambda sync_conn: sync_conn.exec_driver_sql(
                "TRUNCATE TABLE alert_entities, alerts, entities CASCADE"
            )
        )
    try:
        yield
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: sync_conn.exec_driver_sql(
                    "TRUNCATE TABLE alert_entities, alerts, entities CASCADE"
                )
            )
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
