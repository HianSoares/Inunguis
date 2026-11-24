"""Unit and integration tests for /api/v1/entities criticality CRUD."""

import os
import uuid
from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.main import create_app
from app.models import Alert, SourceTool
from app.repositories import AlertRepository
from app.services.normalizer import AlertNormalizer

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


async def test_entities_endpoints_return_503_when_db_unconfigured() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_list = await client.get("/api/v1/entities")
        r_get = await client.get(f"/api/v1/entities/{uuid.uuid4()}")
        r_patch = await client.patch(
            f"/api/v1/entities/{uuid.uuid4()}",
            json={"criticality_tier": "tier_0"},
        )
    assert r_list.status_code == 503
    assert r_get.status_code == 503
    assert r_patch.status_code == 503


async def test_patch_entity_rejects_empty_body_and_invalid_tier_422() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    entity_id = uuid.uuid4()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_empty = await client.patch(f"/api/v1/entities/{entity_id}", json={})
        r_bad_tier = await client.patch(
            f"/api/v1/entities/{entity_id}",
            json={"criticality_tier": "tier_99"},
        )
    assert r_empty.status_code == 422
    assert r_bad_tier.status_code == 422


@pytest.fixture
async def clean_db() -> AsyncIterator[None]:
    """Truncate alert and entity tables around live PostgreSQL integration tests."""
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
async def test_entity_crud_and_alert_risk_recalculation_in_postgres(
    clean_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    normalized = normalizer.normalize(
        SourceTool.QRADAR,
        {
            "id": "QR-ENT-1",
            "description": "Privilege Escalation on Core DC",
            "severity": 8,
            "start_time": "2026-11-24T15:30:00Z",
            "destination_host": "dc01.corp.local",
        },
    )
    async with AsyncSession(engine, expire_on_commit=False) as session:
        repo = AlertRepository(session)
        ingest_res = await repo.ingest_alert(normalized)
        await session.commit()
    await engine.dispose()

    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
    )
    app = create_app(settings=settings)

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_list = await client.get(
                "/api/v1/entities",
                params={"entity_type": "hostname", "search": "dc01"},
            )
            assert r_list.status_code == 200
            list_payload = r_list.json()
            assert list_payload["total"] == 1
            entity_id = list_payload["items"][0]["id"]
            assert list_payload["items"][0]["criticality_tier"] == "unknown"

            r_get = await client.get(f"/api/v1/entities/{entity_id}")
            assert r_get.status_code == 200
            assert r_get.json()["entity_value"] == "dc01.corp.local"

            r_patch = await client.patch(
                f"/api/v1/entities/{entity_id}",
                json={
                    "criticality_tier": "tier_0",
                    "extra_metadata": {"owner": "IAM Team"},
                },
            )
            assert r_patch.status_code == 200
            patch_payload = r_patch.json()
            assert patch_payload["entity"]["criticality_tier"] == "tier_0"
            assert patch_payload["entity"]["extra_metadata"] == {"owner": "IAM Team"}
            assert patch_payload["recalculated_alerts_count"] == 1

            r_404 = await client.get(f"/api/v1/entities/{uuid.uuid4()}")
            assert r_404.status_code == 404

        verify_engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
        async with AsyncSession(verify_engine) as verify_session:
            alert = await verify_session.get(Alert, ingest_res.alert_id)
            assert alert is not None
            assert alert.asset_criticality_score == 25
            assert alert.risk_score == 65
        await verify_engine.dispose()
    finally:
        await app.state.db_manager.dispose()
        await app.state.redis_manager.close()
