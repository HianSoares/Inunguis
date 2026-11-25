"""Unit and integration tests for deterministic fingerprinting and Layer 1 learned rules."""

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.connectors.base import BaseConnector
from app.core.config import Settings
from app.models import (
    Alert,
    AuditLog,
    AuthProvider,
    LearnedRule,
    LearnedRuleStatus,
    QueueType,
    RuleClassification,
    SourceTool,
    TriageAction,
    TriageClassification,
    User,
    UserRole,
)
from app.repositories import AlertRepository, LearnedRuleRepository
from app.schemas.alert import TriageRequest
from app.schemas.ocsf import NormalizedAlertInput
from app.services.fingerprint import (
    build_pattern_summary,
    compute_fingerprint_hash,
    sanitize_volatile_tokens,
)
from app.services.ingestion_service import IngestionService
from app.services.learning_layer1 import (
    InvalidLearnedRuleError,
    Layer1LearningService,
    validate_spike_thresholds,
    validate_ttl_days,
)
from app.services.normalizer import AlertNormalizer
from app.services.triage_service import TriageService

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


class _StubConnector(BaseConnector):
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


def test_fingerprint_invariance_and_well_known_port_preservation() -> None:
    fp_a = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="92213",
        category="Scheduled Backup",
        title=(
            "Backup agent pid=1402 ppid=881 connected from 10.1.2.3:54321 "
            "with sport=60111 uuid 11111111-1111-1111-1111-111111111111"
        ),
        process_name="BackupAgent.exe",
    )
    fp_b = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="92213",
        category="Scheduled   Backup",
        title=(
            "backup agent pid: 9998 ppid=221 connected from 10.1.2.3:61999 "
            "with sport=51200 uuid 22222222-2222-2222-2222-222222222222"
        ),
        process_name="backupagent.exe",
    )
    assert fp_a == fp_b

    # Well-known ports (<= 1024) must remain distinct.
    assert sanitize_volatile_tokens("conn 10.0.0.1:443") != sanitize_volatile_tokens(
        "conn 10.0.0.1:22"
    )
    fp_443 = compute_fingerprint_hash(
        source_tool=SourceTool.QRADAR,
        rule_id="1001",
        category="Network",
        title="Outbound traffic to 10.0.0.5:443",
    )
    fp_22 = compute_fingerprint_hash(
        source_tool=SourceTool.QRADAR,
        rule_id="1001",
        category="Network",
        title="Outbound traffic to 10.0.0.5:22",
    )
    assert fp_443 != fp_22


def test_validate_ttl_and_spike_thresholds() -> None:
    for allowed in (30, 60, 90):
        assert validate_ttl_days(allowed) == allowed

    for invalid in (0, 7, 15, 45, 120):
        with pytest.raises(InvalidLearnedRuleError):
            validate_ttl_days(invalid)

    validate_spike_thresholds(
        baseline_count_per_hour=5,
        spike_multiplier=Decimal("3.00"),
        spike_min_absolute=15,
    )
    with pytest.raises(InvalidLearnedRuleError):
        validate_spike_thresholds(
            baseline_count_per_hour=0,
            spike_multiplier=Decimal("3.00"),
            spike_min_absolute=15,
        )
    with pytest.raises(InvalidLearnedRuleError):
        validate_spike_thresholds(
            baseline_count_per_hour=5,
            spike_multiplier=Decimal("1.20"),
            spike_min_absolute=15,
        )
    with pytest.raises(InvalidLearnedRuleError):
        validate_spike_thresholds(
            baseline_count_per_hour=5,
            spike_multiplier=Decimal("3.00"),
            spike_min_absolute=4,
        )


@pytest.fixture
async def clean_layer1_db() -> AsyncIterator[None]:
    """Truncate core operational tables around PostgreSQL Layer 1 tests."""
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


def _make_wazuh_payload(alert_num: int, *, pid: int, port: int) -> dict[str, Any]:
    return {
        "id": f"WZ-L1-{alert_num}",
        "timestamp": "2026-11-24T17:00:00Z",
        "rule": {
            "id": "99010",
            "level": 8,
            "description": f"Nightly inventory scanner pid={pid} port={port}",
            "groups": ["baseline_maintenance"],
        },
        "agent": {"name": "srv-web-01", "ip": "10.20.1.15"},
    }


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_recurring_benign_closures_propose_pending_rule_and_do_not_auto_route(
    clean_layer1_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            alert_repo = AlertRepository(session)
            alert_ids: list[uuid.UUID] = []
            for idx in range(1, 5):
                normalized = normalizer.normalize(
                    SourceTool.WAZUH,
                    _make_wazuh_payload(idx, pid=1000 + idx, port=50000 + idx),
                )
                res = await alert_repo.ingest_alert(normalized)
                alert_ids.append(res.alert_id)
            await session.commit()

        # Close first 3 alerts as benign_expected via TriageService.
        async with AsyncSession(engine, expire_on_commit=False) as session:
            triage = TriageService(session)
            for idx in range(3):
                await triage.triage_alert(
                    alert_ids[idx],
                    TriageRequest(
                        action=TriageAction.CLOSE,
                        classification=TriageClassification.BENIGN_EXPECTED,
                        justification=(
                            "Validated nightly asset inventory agent running on schedule."
                        ),
                    ),
                )
                rules = list((await session.scalars(select(LearnedRule))).all())
                if idx < 2:
                    assert rules == []
                else:
                    assert len(rules) == 1
                    rule = rules[0]
                    assert rule.status == LearnedRuleStatus.PENDING_APPROVAL.value
                    assert rule.ttl_days == 30
                    assert rule.default_classification == RuleClassification.BENIGN_EXPECTED.value

            # Audit log should include learned_rule.created
            audit_rows = list(
                (
                    await session.scalars(
                        select(AuditLog).where(AuditLog.action == "learned_rule.created")
                    )
                ).all()
            )
            assert len(audit_rows) == 1

        # Pending approval rule must NOT route newly ingested alerts yet.
        settings = Settings(_env_file=None, app_env="test", ingestion_mock_mode=True)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            stub = _StubConnector([_make_wazuh_payload(5, pid=7777, port=61111)], settings)
            service = IngestionService(session=session, settings=settings, connectors=[stub])
            await service.sync()

            persisted = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-L1-5")
                )
            ).scalar_one()
            assert persisted.queue_type == QueueType.TRIAGE.value
            # Layer 1 rule is still pending_approval (must NOT apply -30 or auto-route),
            # while Layer 2 semantic memory safely applies soft -15 in active triage.
            assert persisted.historical_factor_score == 15
            assert persisted.matched_rule_id is None
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_recent_true_positive_blocks_layer1_candidate_promotion(
    clean_layer1_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            alert_repo = AlertRepository(session)
            alert_ids: list[uuid.UUID] = []
            for idx in range(1, 5):
                normalized = normalizer.normalize(
                    SourceTool.WAZUH,
                    _make_wazuh_payload(idx, pid=2000 + idx, port=52000 + idx),
                )
                res = await alert_repo.ingest_alert(normalized)
                alert_ids.append(res.alert_id)
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            triage = TriageService(session)
            await triage.triage_alert(
                alert_ids[0],
                TriageRequest(
                    action=TriageAction.CLOSE,
                    classification=TriageClassification.TRUE_POSITIVE,
                    justification="Confirmed unauthorized execution disguised as inventory script.",
                ),
            )
            for idx in range(1, 4):
                await triage.triage_alert(
                    alert_ids[idx],
                    TriageRequest(
                        action=TriageAction.CLOSE,
                        classification=TriageClassification.BENIGN_EXPECTED,
                        justification=(
                            "Closing later alerts as benign must not create rule after TP."
                        ),
                    ),
                )
            rules = list((await session.scalars(select(LearnedRule))).all())
            assert rules == []
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_active_layer1_rule_routes_to_expected_baseline_and_respects_expiry(
    clean_layer1_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(_env_file=None, app_env="test", ingestion_mock_mode=True)

    try:
        # 1) Active non-expired rule -> routes matching alert with -30 Risk Score.
        sample_payload = _make_wazuh_payload(1, pid=1111, port=55555)
        fp_hash = compute_fingerprint_hash(
            source_tool=SourceTool.WAZUH,
            rule_id="99010",
            category="baseline_maintenance",
            title=sample_payload["rule"]["description"],
        )

        async with AsyncSession(engine, expire_on_commit=False) as session:
            user = User(
                username="det.eng",
                email="det.eng@hubsoar.local",
                display_name="Detection Engineer",
                role=UserRole.DETECTION_ENGINEER.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="det-eng",
            )
            session.add(user)
            await session.flush()

            l1 = Layer1LearningService(session)
            active_rule = await l1.create_rule(
                fingerprint_hash=fp_hash,
                source_tool=SourceTool.WAZUH,
                rule_name="wazuh:99010 - Nightly inventory scanner",
                pattern_summary=build_pattern_summary(
                    source_tool=SourceTool.WAZUH,
                    rule_id="99010",
                    category="baseline_maintenance",
                    title=sample_payload["rule"]["description"],
                ),
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Approved 60d baseline rule for nightly scanner.",
                ttl_days=60,
                created_by=user.id,
                approved_by=user.id,
                status=LearnedRuleStatus.ACTIVE,
            )
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            # New event has different PID and port, same canonical fingerprint.
            stub = _StubConnector([_make_wazuh_payload(2, pid=9999, port=63210)], settings)
            ingestion = IngestionService(session=session, settings=settings, connectors=[stub])
            await ingestion.sync()

            persisted = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-L1-2")
                )
            ).scalar_one()
            # level 8 => high (base=40) + unknown asset (8) - historical (30) = 18
            assert persisted.queue_type == QueueType.EXPECTED_BASELINE.value
            assert persisted.historical_factor_score == 30
            assert persisted.risk_score == 18
            assert persisted.matched_rule_id == active_rule.id

            repo = LearnedRuleRepository(session)
            refreshed_rule = await repo.get_by_id(active_rule.id)
            assert refreshed_rule is not None
            assert refreshed_rule.hit_count == 1

        # 2) Expired rule (activated 45d ago with TTL 30d) must NOT route alerts.
        async with AsyncSession(engine, expire_on_commit=False) as session:
            stmt = (
                "TRUNCATE TABLE audit_logs, triage_history, alert_entities, alerts, "
                "learned_rules, entities, users RESTART IDENTITY CASCADE"
            )
            await session.execute(text(stmt))
            user2 = User(
                username="det.eng2",
                email="det.eng2@hubsoar.local",
                display_name="Detection Engineer 2",
                role=UserRole.DETECTION_ENGINEER.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="det-eng-2",
            )
            session.add(user2)
            await session.flush()

            l1 = Layer1LearningService(session)
            await l1.create_rule(
                fingerprint_hash=fp_hash,
                source_tool=SourceTool.WAZUH,
                rule_name="Expired scanner baseline",
                pattern_summary={"rule_id": "99010"},
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Expired 30d rule test.",
                ttl_days=30,
                created_by=user2.id,
                approved_by=user2.id,
                status=LearnedRuleStatus.ACTIVE,
                now=datetime.now(tz=UTC) - timedelta(days=45),
            )
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            stub_expired = _StubConnector(
                [_make_wazuh_payload(3, pid=3333, port=59999)],
                settings,
            )
            ingestion = IngestionService(
                session=session,
                settings=settings,
                connectors=[stub_expired],
            )
            await ingestion.sync()

            persisted_expired = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-L1-3")
                )
            ).scalar_one()
            assert persisted_expired.queue_type == QueueType.TRIAGE.value
            assert persisted_expired.historical_factor_score == 0
            assert persisted_expired.risk_score == 48
            assert persisted_expired.matched_rule_id is None
    finally:
        await engine.dispose()
