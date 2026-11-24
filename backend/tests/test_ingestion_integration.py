"""Integration tests for idempotent alert ingestion and shared entity linking."""

import os
import uuid
from collections.abc import AsyncIterator

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models import Alert, AlertEntity, Entity, SourceTool
from app.repositories import AlertRepository
from app.services.normalizer import AlertNormalizer

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    """Provide a savepoint-isolated AsyncSession rolled back after each test."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    async with engine.connect() as conn:
        outer_tx = await conn.begin()
        session = AsyncSession(
            bind=conn,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )
        try:
            yield session
        finally:
            await session.close()
            await outer_tx.rollback()
    await engine.dispose()


async def test_ingest_alert_is_idempotent_on_duplicate_external_id(
    db_session: AsyncSession,
) -> None:
    normalizer = AlertNormalizer()
    repo = AlertRepository(db_session)

    suffix = uuid.uuid4().hex[:8]
    raw_qradar = {
        "id": f"QR-OFF-{suffix}",
        "description": "Repeated Brute Force",
        "severity": 8,
        "start_time": "2026-11-24T14:00:00Z",
        "offense_source": "10.20.30.99",
        "destination_host": f"srv-{suffix}.corp.local",
        "username": "svc_audit",
        "rules": [{"id": 100412}],
    }

    normalized = normalizer.normalize(SourceTool.QRADAR, raw_qradar)
    first = await repo.ingest_alert(normalized)
    second = await repo.ingest_alert(normalized)

    assert first.created is True
    assert second.created is False
    assert first.alert_id == second.alert_id
    assert first.entity_count == 3

    alert_count = await db_session.scalar(
        select(func.count()).select_from(Alert).where(
            Alert.external_alert_id == f"QR-OFF-{suffix}",
        )
    )
    assert alert_count == 1

    link_count = await db_session.scalar(
        select(func.count()).select_from(AlertEntity).where(
            AlertEntity.alert_id == first.alert_id,
        )
    )
    assert link_count == 3


async def test_shared_entities_are_reused_across_tools_and_allowlist_persists(
    db_session: AsyncSession,
) -> None:
    normalizer = AlertNormalizer()
    repo = AlertRepository(db_session)
    suffix = uuid.uuid4().hex[:8]
    shared_host = f"dc-{suffix}.corp.local"

    tier0_host = Entity(
        entity_type="hostname",
        entity_value=shared_host,
        criticality_tier="tier_0",
        is_correlatable=True,
    )
    db_session.add(tier0_host)
    await db_session.flush()

    qradar_alert = normalizer.normalize(
        SourceTool.QRADAR,
        {
            "id": f"QR-{suffix}",
            "description": "Kerberos Anomaly",
            "severity": 8,
            "start_time": "2026-11-24T14:05:00Z",
            "destination_host": shared_host.upper(),
        },
    )
    wazuh_alert = normalizer.normalize(
        SourceTool.WAZUH,
        {
            "id": f"WZ-{suffix}",
            "timestamp": "2026-11-24T14:06:00Z",
            "rule": {"id": "92213", "level": 10, "description": "Sysmon LSASS"},
            "agent": {"name": shared_host, "ip": "10.10.0.10"},
            "data": {"srcip": "127.0.0.1"},
        },
    )

    res_qr = await repo.ingest_alert(qradar_alert)
    res_wz = await repo.ingest_alert(wazuh_alert)

    assert res_qr.created is True
    assert res_wz.created is True

    persisted_qr = await db_session.get(Alert, res_qr.alert_id)
    assert persisted_qr is not None
    assert persisted_qr.asset_criticality_score == 25
    assert persisted_qr.risk_score == 65

    host_count = await db_session.scalar(
        select(func.count()).select_from(Entity).where(
            Entity.entity_type == "hostname",
            Entity.entity_value == shared_host,
        )
    )
    assert host_count == 1

    loopback = await db_session.scalar(
        select(Entity).where(Entity.entity_type == "ip", Entity.entity_value == "127.0.0.1")
    )
    assert loopback is not None
    assert loopback.is_correlatable is False
