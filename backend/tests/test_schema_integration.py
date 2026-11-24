"""Integration tests validating PostgreSQL schema constraints and triggers."""

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.models import Alert, AuditLog, LearnedRule, User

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


def _make_user(*, auth_provider: str = "local", include_password: bool = True) -> User:
    suffix = uuid.uuid4().hex[:8]
    hashed = f"$argon2id$v=19$m=65536,t=3,p=4${uuid.uuid4().hex}" if include_password else None
    return User(
        username=f"analyst_{suffix}",
        email=f"analyst_{suffix}@corp.local",
        display_name="SOC Analyst",
        role="soc_analyst_n1",
        auth_provider=auth_provider,
        password_hash=hashed,
    )


def _make_alert(*, external_alert_id: str, risk_score: int = 58) -> Alert:
    return Alert(
        source_tool="qradar",
        external_alert_id=external_alert_id,
        rule_id="100412",
        fingerprint_hash="b" * 64,
        title="Test Alert",
        description="Test description",
        category="Authentication",
        severity="high",
        base_severity_score=40,
        asset_criticality_score=18,
        risk_score=risk_score,
        normalized_ocsf={"class_uid": 2004},
        raw_payload={"id": 1},
        event_timestamp=datetime.now(tz=UTC),
    )


async def test_local_user_without_password_hash_is_rejected(
    db_session: AsyncSession,
) -> None:
    user = _make_user(auth_provider="local", include_password=False)
    db_session.add(user)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_learned_rule_rejects_invalid_ttl_days(db_session: AsyncSession) -> None:
    user = _make_user()
    db_session.add(user)
    await db_session.flush()

    bad_rule = LearnedRule(
        fingerprint_hash="a" * 64,
        source_tool="wazuh",
        rule_name="Noisy Backup Agent",
        pattern_summary={"rule_id": "1001"},
        default_classification="benign_expected",
        justification_template="Scheduled nightly backup",
        ttl_days=45,
        created_by=user.id,
    )
    db_session.add(bad_rule)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_alert_constraints_and_idempotency(db_session: AsyncSession) -> None:
    ext_id = f"OFF-{uuid.uuid4().hex[:8]}"
    first = _make_alert(external_alert_id=ext_id)
    db_session.add(first)
    await db_session.flush()

    duplicate = _make_alert(external_alert_id=ext_id)
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()

    out_of_range = _make_alert(
        external_alert_id=f"OFF-{uuid.uuid4().hex[:8]}",
        risk_score=105,
    )
    db_session.add(out_of_range)
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


async def test_audit_logs_blocks_update_and_delete_via_trigger(
    db_session: AsyncSession,
) -> None:
    entry = AuditLog(
        actor_type="system",
        action="alert.ingested",
        target_type="alert",
        target_id=str(uuid.uuid4()),
        prev_hash="0" * 64,
        entry_hash=uuid.uuid4().hex * 2,
        details={"source_tool": "wazuh"},
    )
    db_session.add(entry)
    await db_session.flush()

    with pytest.raises(DBAPIError) as update_exc:
        await db_session.execute(
            text("UPDATE audit_logs SET action = 'tampered' WHERE id = :id"),
            {"id": entry.id},
        )
    assert "audit_logs is append-only" in str(update_exc.value)
    await db_session.rollback()

    entry_for_delete = AuditLog(
        actor_type="system",
        action="rule.approved",
        target_type="learned_rule",
        target_id=str(uuid.uuid4()),
        prev_hash="1" * 64,
        entry_hash=uuid.uuid4().hex * 2,
        details={},
    )
    db_session.add(entry_for_delete)
    await db_session.flush()

    with pytest.raises(DBAPIError) as delete_exc:
        await db_session.execute(
            text("DELETE FROM audit_logs WHERE id = :id"),
            {"id": entry_for_delete.id},
        )
    assert "audit_logs is append-only" in str(delete_exc.value)
    await db_session.rollback()
