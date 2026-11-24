"""Unit and integration tests for immutable hash-chained audit_logs API and service."""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.main import create_app
from app.models import AuditActorType, AuditLog, SourceTool
from app.repositories import AlertRepository
from app.services.audit_service import (
    GENESIS_PREV_HASH,
    AuditService,
    compute_audit_entry_hash,
    sanitize_source_ip,
    verify_audit_chain,
)
from app.services.normalizer import AlertNormalizer

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


async def test_audit_endpoints_return_503_when_db_unconfigured() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_list = await client.get("/api/v1/audit-logs")
        r_verify = await client.get("/api/v1/audit-logs/verify")
    assert r_list.status_code == 503
    assert r_verify.status_code == 503


def test_compute_hash_is_deterministic_across_key_order_and_timezone() -> None:
    ts_utc = datetime(2026, 11, 24, 18, 0, 0, 123456, tzinfo=UTC)
    ts_brt = ts_utc.astimezone(timezone(timedelta(hours=-3)))
    actor_id = uuid.UUID("11111111-1111-1111-1111-111111111111")

    h1 = compute_audit_entry_hash(
        prev_hash=GENESIS_PREV_HASH,
        sequence_num=1,
        created_at=ts_utc,
        actor_type="user",
        actor_id=actor_id,
        action="alert.triage.close",
        target_type="alert",
        target_id="abc",
        details={"b": 2, "a": 1},
    )
    h2 = compute_audit_entry_hash(
        prev_hash=GENESIS_PREV_HASH,
        sequence_num=1,
        created_at=ts_brt,
        actor_type="user",
        actor_id=actor_id,
        action="alert.triage.close",
        target_type="alert",
        target_id="abc",
        details={"a": 1, "b": 2},
    )
    assert h1 == h2
    assert len(h1) == 64


def test_sanitize_source_ip_handles_valid_and_invalid_values() -> None:
    assert sanitize_source_ip("10.20.30.40") == "10.20.30.40"
    assert sanitize_source_ip(" 2001:db8::1 ") == "2001:db8::1"
    assert sanitize_source_ip("testclient") is None
    assert sanitize_source_ip("not-an-ip") is None
    assert sanitize_source_ip(None) is None


def test_verify_audit_chain_detects_hash_prev_and_sequence_tampering() -> None:
    now = datetime(2026, 11, 24, 18, 0, 0, tzinfo=UTC)
    h1 = compute_audit_entry_hash(
        prev_hash=GENESIS_PREV_HASH,
        sequence_num=1,
        created_at=now,
        actor_type="system",
        actor_id=None,
        action="entity.updated",
        target_type="entity",
        target_id="e1",
        details={"tier": "tier_0"},
    )
    e1 = AuditLog(
        sequence_num=1,
        actor_type="system",
        actor_id=None,
        action="entity.updated",
        target_type="entity",
        target_id="e1",
        details={"tier": "tier_0"},
        prev_hash=GENESIS_PREV_HASH,
        entry_hash=h1,
        created_at=now,
    )
    h2 = compute_audit_entry_hash(
        prev_hash=h1,
        sequence_num=2,
        created_at=now,
        actor_type="system",
        actor_id=None,
        action="entity.updated",
        target_type="entity",
        target_id="e2",
        details={"tier": "tier_1"},
    )
    e2 = AuditLog(
        sequence_num=2,
        actor_type="system",
        actor_id=None,
        action="entity.updated",
        target_type="entity",
        target_id="e2",
        details={"tier": "tier_1"},
        prev_hash=h1,
        entry_hash=h2,
        created_at=now,
    )

    assert verify_audit_chain([]).is_valid is True
    assert verify_audit_chain([e1, e2]).is_valid is True

    # Tamper details on entry 2 -> entry_hash_mismatch
    e2.details = {"tier": "tier_3"}
    res_hash = verify_audit_chain([e1, e2])
    assert res_hash.is_valid is False
    assert res_hash.broken_at_sequence_num == 2
    assert res_hash.failure_reason == "entry_hash_mismatch"

    # Tamper prev_hash on entry 2 -> prev_hash_mismatch
    e2.details = {"tier": "tier_1"}
    e2.prev_hash = "f" * 64
    res_prev = verify_audit_chain([e1, e2])
    assert res_prev.is_valid is False
    assert res_prev.broken_at_sequence_num == 2
    assert res_prev.failure_reason == "prev_hash_mismatch"

    # Sequence gap on entry 2 -> sequence_gap
    e2.prev_hash = h1
    e2.sequence_num = 3
    res_seq = verify_audit_chain([e1, e2])
    assert res_seq.is_valid is False
    assert res_seq.broken_at_sequence_num == 3
    assert res_seq.failure_reason == "sequence_gap"


@pytest.fixture
async def clean_audit_db() -> AsyncIterator[None]:
    """Reset audit, triage, alert, entity, and user tables around PG16 tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    stmt = (
        "TRUNCATE TABLE audit_logs, triage_history, alert_entities, alerts, entities, users "
        "RESTART IDENTITY CASCADE"
    )
    async with engine.begin() as conn:
        await conn.run_sync(lambda sync_conn: sync_conn.exec_driver_sql(stmt))
    try:
        yield
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(lambda sync_conn: sync_conn.exec_driver_sql(stmt))
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_triage_and_entity_mutations_emit_verified_audit_chain_in_postgres(
    clean_audit_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    normalized = normalizer.normalize(
        SourceTool.QRADAR,
        {
            "id": "QR-AUDIT-1",
            "description": "Suspicious Kerberoasting Activity",
            "severity": 8,
            "start_time": "2026-11-24T16:00:00Z",
            "destination_host": "dc03.corp.local",
        },
    )
    async with AsyncSession(engine, expire_on_commit=False) as session:
        repo = AlertRepository(session)
        ingest_res = await repo.ingest_alert(normalized)
        await session.commit()
    await engine.dispose()

    alert_id = ingest_res.alert_id
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
    )
    app = create_app(settings=settings)
    corr_id = "corr-audit-chain-01"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_entities = await client.get("/api/v1/entities", params={"search": "dc03.corp.local"})
        assert r_entities.status_code == 200
        entity_id = r_entities.json()["items"][0]["id"]

        r_patch = await client.patch(
            f"/api/v1/entities/{entity_id}",
            headers={"X-Correlation-Id": corr_id},
            json={"criticality_tier": "tier_0"},
        )
        assert r_patch.status_code == 200

        r_claim = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            headers={"X-Correlation-Id": corr_id},
            json={
                "action": "claim",
                "justification": "Claiming Kerberoasting alert for forensic audit test.",
            },
        )
        assert r_claim.status_code == 200

        r_close = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            headers={"X-Correlation-Id": corr_id},
            json={
                "action": "close",
                "classification": "true_positive",
                "justification": "Confirmed incident escalated to IR team with full containment.",
            },
        )
        assert r_close.status_code == 200

        r_logs = await client.get("/api/v1/audit-logs", params={"correlation_id": corr_id})
        assert r_logs.status_code == 200
        logs_body = r_logs.json()
        assert logs_body["total"] == 3
        actions = [item["action"] for item in logs_body["items"]]
        assert actions == ["alert.triage.close", "alert.triage.claim", "entity.updated"]
        assert logs_body["items"][0]["prev_hash"] == logs_body["items"][1]["entry_hash"]
        assert logs_body["items"][1]["prev_hash"] == logs_body["items"][2]["entry_hash"]
        assert logs_body["items"][2]["prev_hash"] == GENESIS_PREV_HASH

        r_filtered = await client.get(
            "/api/v1/audit-logs",
            params={"action": "entity.updated", "target_type": "entity"},
        )
        assert r_filtered.status_code == 200
        assert r_filtered.json()["total"] == 1

        r_verify = await client.get("/api/v1/audit-logs/verify")
        assert r_verify.status_code == 200
        verify_body = r_verify.json()
        assert verify_body["is_valid"] is True
        assert verify_body["checked_count"] == 3
        assert verify_body["first_sequence_num"] == 1
        assert verify_body["last_sequence_num"] == 3


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_concurrent_audit_appends_preserve_chain_integrity_in_postgres(
    clean_audit_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)

    async def append_worker(idx: int) -> None:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            service = AuditService(session)
            await service.record_event(
                actor_type=AuditActorType.WORKER,
                action="alert.ingested",
                target_type="alert",
                target_id=f"alert-{idx}",
                source_ip="10.10.0.5",
                details={"worker_index": idx},
            )
            await session.commit()

    try:
        await asyncio.gather(*(append_worker(i) for i in range(5)))
        async with AsyncSession(engine, expire_on_commit=False) as session:
            result = await AuditService(session).verify_chain()
        assert result.is_valid is True
        assert result.checked_count == 5
        assert result.first_sequence_num == 1
        assert result.last_sequence_num == 5
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_tamper_detection_catches_direct_sql_modification_in_postgres(
    clean_audit_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            service = AuditService(session)
            for idx in range(1, 4):
                await service.record_event(
                    actor_type=AuditActorType.SYSTEM,
                    action="rule.evaluated",
                    target_type="learned_rule",
                    target_id=f"rule-{idx}",
                    details={"step": idx},
                )
            await session.commit()

        # Temporarily bypass append-only trigger to simulate database-level tampering.
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda s: s.exec_driver_sql(
                    "ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only"
                )
            )
            try:
                await conn.run_sync(
                    lambda s: s.exec_driver_sql(
                        "UPDATE audit_logs SET details = '{\"step\": 999}'::jsonb "
                        "WHERE sequence_num = 2"
                    )
                )
            finally:
                await conn.run_sync(
                    lambda s: s.exec_driver_sql(
                        "ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only"
                    )
                )

        settings = Settings(
            _env_file=None,
            app_env="test",
            database_url=SecretStr(_DATABASE_URL),
        )
        app = create_app(settings=settings)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_verify = await client.get("/api/v1/audit-logs/verify")
            assert r_verify.status_code == 200
            body = r_verify.json()
            assert body["is_valid"] is False
            assert body["checked_count"] == 3
            assert body["broken_at_sequence_num"] == 2
            assert body["failure_reason"] == "entry_hash_mismatch"
    finally:
        await engine.dispose()
