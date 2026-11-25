"""Unit and integration tests for Redis sliding-window Spike Detection."""

import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, cast

import pytest
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.connectors.base import BaseConnector
from app.core.config import Settings
from app.models import (
    Alert,
    AuditLog,
    AuthProvider,
    LearnedRuleStatus,
    QueueType,
    RuleClassification,
    SourceTool,
    User,
    UserRole,
)
from app.repositories import LearnedRuleRepository
from app.schemas.ocsf import NormalizedAlertInput
from app.services.audit_service import AuditService
from app.services.fingerprint import build_pattern_summary, compute_fingerprint_hash
from app.services.ingestion_service import IngestionService
from app.services.learning_layer1 import Layer1LearningService
from app.services.spike_detector import (
    SPIKE_REDIS_KEY_PREFIX,
    InMemorySlidingWindowStore,
    SpikeDetectorService,
    compute_spike_threshold,
)

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
_REDIS_URL = os.getenv("REDIS_URL", "").strip()


class _BurstStubConnector(BaseConnector):
    source_tool = SourceTool.WAZUH

    def __init__(self, payloads: list[dict[str, Any]], settings: Settings) -> None:
        super().__init__(settings)
        self._payloads = payloads

    def _get_base_url(self) -> str:
        return "https://wazuh.corp.example"

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        return self._payloads

    async def fetch_normalized_alerts(self) -> list[NormalizedAlertInput]:
        return [self._normalizer.normalize(self.source_tool, p) for p in self._payloads]


class _BrokenPipeline:
    async def __aenter__(self) -> "_BrokenPipeline":
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    def zremrangebyscore(self, *_args: object) -> None:
        return None

    def zadd(self, *_args: object) -> None:
        return None

    def zcard(self, *_args: object) -> None:
        return None

    def expire(self, *_args: object) -> None:
        return None

    async def execute(self) -> list[object]:
        raise RedisError("Redis unavailable")


class _BrokenRedis:
    def pipeline(self, *, transaction: bool = True) -> _BrokenPipeline:
        _ = transaction
        return _BrokenPipeline()


def test_compute_spike_threshold_max_rule() -> None:
    # 5 * 3.00 = 15 vs min 15 -> 15
    assert compute_spike_threshold(
        baseline_count_per_hour=5,
        spike_multiplier=Decimal("3.00"),
        spike_min_absolute=15,
    ) == Decimal("15.00")

    # 2 * 2.00 = 4 vs min 5 -> 5
    assert compute_spike_threshold(
        baseline_count_per_hour=2,
        spike_multiplier=Decimal("2.00"),
        spike_min_absolute=5,
    ) == Decimal("5")

    # 10 * 3.50 = 35 vs min 15 -> 35
    assert compute_spike_threshold(
        baseline_count_per_hour=10,
        spike_multiplier=Decimal("3.50"),
        spike_min_absolute=15,
    ) == Decimal("35.00")


async def test_sliding_window_prunes_old_events_and_prevents_false_spike() -> None:
    store = InMemorySlidingWindowStore()
    detector = SpikeDetectorService(window_minutes=60, fallback_store=store)
    t0 = datetime(2026, 11, 24, 15, 0, 0, tzinfo=UTC)

    # 5 historical events at t0
    for idx in range(5):
        res = await detector.record_and_evaluate(
            fingerprint_hash="f" * 64,
            event_id=f"old-{idx}",
            baseline_count_per_hour=2,
            spike_multiplier=Decimal("2.00"),
            spike_min_absolute=5,
            event_time=t0,
        )
        assert res.is_spike is False

    # 61 minutes later, old events must be pruned from the 60-min window
    res_later = await detector.record_and_evaluate(
        fingerprint_hash="f" * 64,
        event_id="new-1",
        baseline_count_per_hour=2,
        spike_multiplier=Decimal("2.00"),
        spike_min_absolute=5,
        event_time=t0 + timedelta(minutes=61),
    )
    assert res_later.backend == "memory"
    assert res_later.observed_count == 1
    assert res_later.is_spike is False


async def test_redis_failure_fails_safe_without_raising() -> None:
    detector = SpikeDetectorService(redis_client=cast(Redis, _BrokenRedis()))
    result = await detector.record_and_evaluate(
        fingerprint_hash="e" * 64,
        event_id="evt-1",
        baseline_count_per_hour=2,
        spike_multiplier=Decimal("2.00"),
        spike_min_absolute=5,
    )
    assert result.is_spike is False
    assert result.observed_count == 0
    assert result.backend == "disabled"


@pytest.fixture
async def clean_spike_env() -> AsyncIterator[None]:
    """Reset PostgreSQL tables around live PostgreSQL + Redis spike tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    stmt = (
        "TRUNCATE TABLE audit_logs, triage_history, alert_entities, alerts, "
        "learned_rules, entities, users RESTART IDENTITY CASCADE"
    )
    async with engine.begin() as conn:
        await conn.run_sync(lambda s: s.exec_driver_sql(stmt))
    try:
        yield
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(lambda s: s.exec_driver_sql(stmt))
        await engine.dispose()


@pytest.mark.skipif(
    not (_DATABASE_URL and _REDIS_URL),
    reason="Requires live PostgreSQL DATABASE_URL and Redis REDIS_URL.",
)
async def test_burst_breaches_baseline_and_triggers_spike_override_in_postgres_and_redis(
    clean_spike_env: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    redis_client = Redis.from_url(_REDIS_URL, decode_responses=True)
    settings = Settings(_env_file=None, app_env="test", ingestion_mock_mode=True)

    payloads: list[dict[str, Any]] = [
        {
            "id": f"WZ-SPK-{idx}",
            "timestamp": f"2026-11-24T18:00:0{idx}Z",
            "rule": {
                "id": "99100",
                "level": 6,
                "description": f"Scheduled updater pid={3000 + idx} port={55000 + idx}",
                "groups": ["maintenance"],
            },
            "agent": {"name": "srv-worker-01", "ip": "10.30.1.50"},
        }
        for idx in range(1, 8)
    ]
    fp_hash = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="99100",
        category="maintenance",
        title=payloads[0]["rule"]["description"],
    )
    redis_key = f"{SPIKE_REDIS_KEY_PREFIX}{fp_hash}"
    await redis_client.delete(redis_key)

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            user = User(
                username="spike.eng",
                email="spike.eng@hubsoar.local",
                display_name="Spike Engineer",
                role=UserRole.DETECTION_ENGINEER.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="spike-eng",
            )
            session.add(user)
            await session.flush()

            l1 = Layer1LearningService(session)
            rule = await l1.create_rule(
                fingerprint_hash=fp_hash,
                source_tool=SourceTool.WAZUH,
                rule_name="wazuh:99100 - Scheduled updater",
                pattern_summary=build_pattern_summary(
                    source_tool=SourceTool.WAZUH,
                    rule_id="99100",
                    category="maintenance",
                    title=payloads[0]["rule"]["description"],
                ),
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Approved baseline rule with threshold 5/h.",
                ttl_days=30,
                created_by=user.id,
                approved_by=user.id,
                status=LearnedRuleStatus.ACTIVE,
                baseline_count_per_hour=2,
                spike_multiplier=Decimal("2.00"),
                spike_min_absolute=5,
            )
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            stub = _BurstStubConnector(payloads, settings)
            ingestion = IngestionService(
                session=session,
                settings=settings,
                connectors=[stub],
                redis_client=redis_client,
            )
            sync_summary = await ingestion.sync()
            assert sync_summary.total_created == 7

            stored_alerts = list(
                (
                    await session.scalars(
                        select(Alert).order_by(Alert.external_alert_id.asc())
                    )
                ).all()
            )
            assert len(stored_alerts) == 7

            # Events 1..5 stay within threshold <= 5 -> expected_baseline, score = 3 (25+8-30)
            for idx in range(5):
                alert = stored_alerts[idx]
                assert alert.spike_detected is False
                assert alert.queue_type == QueueType.EXPECTED_BASELINE.value
                assert alert.historical_factor_score == 30
                assert alert.risk_score == 3
                assert alert.matched_rule_id == rule.id

            # Events 6..7 breach threshold (> 5) -> spike override >= 85 and queue triage
            for idx in range(5, 7):
                alert = stored_alerts[idx]
                assert alert.spike_detected is True
                assert alert.queue_type == QueueType.TRIAGE.value
                assert alert.historical_factor_score == 0
                assert alert.risk_score == 85
                assert alert.matched_rule_id is None

            repo = LearnedRuleRepository(session)
            refreshed_rule = await repo.get_by_id(rule.id)
            assert refreshed_rule is not None
            assert refreshed_rule.hit_count == 5
            assert refreshed_rule.spike_count == 2

            spike_audits = list(
                (
                    await session.scalars(
                        select(AuditLog).where(AuditLog.action == "spike.detected")
                    )
                ).all()
            )
            assert len(spike_audits) == 2

            chain_result = await AuditService(session).verify_chain()
            assert chain_result.is_valid is True
            assert chain_result.checked_count == 3
    finally:
        await redis_client.delete(redis_key)
        await redis_client.aclose()
        await engine.dispose()
