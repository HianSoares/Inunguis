"""Unit and integration tests for Layer 1 TTL expiration and expected_baseline reopen API."""

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.connectors.base import BaseConnector
from app.core.config import Settings
from app.main import create_app
from app.models import (
    Alert,
    AlertStatus,
    AuditLog,
    AuthProvider,
    LearnedRule,
    LearnedRuleStatus,
    QueueType,
    RuleClassification,
    SourceTool,
    TriageHistory,
    User,
    UserRole,
)
from app.schemas.ocsf import NormalizedAlertInput
from app.services.audit_service import AuditService
from app.services.fingerprint import build_pattern_summary, compute_fingerprint_hash
from app.services.ingestion_service import IngestionService
from app.services.learning_layer1 import Layer1LearningService
from app.workers.celery_app import create_celery_app
from app.workers.tasks_maintenance import run_expire_learned_rules_cycle

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


class _MaintenanceStubConnector(BaseConnector):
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


def test_celery_beat_registers_ttl_expiration_task() -> None:
    app = create_celery_app(
        Settings(_env_file=None, app_env="test", ttl_expiration_interval_seconds=1800)
    )
    assert "app.workers.tasks_maintenance" in app.conf.include
    assert "expire-learned-rules-ttl" in app.conf.beat_schedule
    entry = app.conf.beat_schedule["expire-learned-rules-ttl"]
    assert entry["task"] == "hub_soar.maintenance.expire_learned_rules"
    assert entry["schedule"] == 1800.0


async def test_expected_and_reopen_endpoints_handle_503_and_422() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    alert_id = uuid.uuid4()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_expected = await client.get("/api/v1/alerts/expected")
        r_short = await client.post(
            f"/api/v1/alerts/{alert_id}/reopen",
            json={"justification": "too short"},
        )
        r_reopen_503 = await client.post(
            f"/api/v1/alerts/{alert_id}/reopen",
            json={"justification": "Valid reason to move back to active triage queue."},
        )

    assert r_expected.status_code == 503
    assert r_short.status_code == 422
    assert r_reopen_503.status_code == 503


@pytest.fixture
async def clean_ttl_db() -> AsyncIterator[None]:
    """Truncate core tables before and after PostgreSQL TTL/expected queue tests."""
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
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_ttl_expiration_job_marks_due_rules_expired_and_stops_routing(
    clean_ttl_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        ingestion_mock_mode=True,
    )

    due_payload: dict[str, Any] = {
        "id": "WZ-TTL-DUE-1",
        "timestamp": "2026-11-25T10:00:00Z",
        "rule": {
            "id": "99201",
            "level": 8,
            "description": "Scheduled due scanner",
            "groups": ["ops"],
        },
        "agent": {"name": "srv-ttl-01", "ip": "10.40.0.10"},
    }
    due_fp = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="99201",
        category="ops",
        title="Scheduled due scanner",
    )
    fresh_fp = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="99202",
        category="ops",
        title="Scheduled fresh scanner",
    )

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            user = User(
                username="ttl.eng",
                email="ttl.eng@hubsoar.local",
                display_name="TTL Engineer",
                role=UserRole.DETECTION_ENGINEER.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="ttl-eng",
            )
            session.add(user)
            await session.flush()

            l1 = Layer1LearningService(session)
            due_rule = await l1.create_rule(
                fingerprint_hash=due_fp,
                source_tool=SourceTool.WAZUH,
                rule_name="wazuh:99201 - Due scanner",
                pattern_summary=build_pattern_summary(
                    source_tool=SourceTool.WAZUH,
                    rule_id="99201",
                    category="ops",
                    title="Scheduled due scanner",
                ),
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Activated 31 days ago.",
                ttl_days=30,
                created_by=user.id,
                approved_by=user.id,
                status=LearnedRuleStatus.ACTIVE,
                now=datetime.now(tz=UTC) - timedelta(days=31),
            )
            fresh_rule = await l1.create_rule(
                fingerprint_hash=fresh_fp,
                source_tool=SourceTool.WAZUH,
                rule_name="wazuh:99202 - Fresh scanner",
                pattern_summary=build_pattern_summary(
                    source_tool=SourceTool.WAZUH,
                    rule_id="99202",
                    category="ops",
                    title="Scheduled fresh scanner",
                ),
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Activated today for 60d.",
                ttl_days=60,
                created_by=user.id,
                approved_by=user.id,
                status=LearnedRuleStatus.ACTIVE,
                now=datetime.now(tz=UTC),
            )
            await session.commit()

        summary = await run_expire_learned_rules_cycle(settings=settings)
        assert summary["expired_count"] == 1
        assert summary["expired_rule_ids"] == [str(due_rule.id)]

        async with AsyncSession(engine, expire_on_commit=False) as session:
            refreshed_due = (
                await session.execute(select(LearnedRule).where(LearnedRule.id == due_rule.id))
            ).scalar_one()
            refreshed_fresh = (
                await session.execute(select(LearnedRule).where(LearnedRule.id == fresh_rule.id))
            ).scalar_one()
            assert refreshed_due.status == LearnedRuleStatus.EXPIRED.value
            assert refreshed_fresh.status == LearnedRuleStatus.ACTIVE.value

            expired_audits = list(
                (
                    await session.scalars(
                        select(AuditLog).where(AuditLog.action == "learned_rule.expired")
                    )
                ).all()
            )
            assert len(expired_audits) == 1
            assert expired_audits[0].target_id == str(due_rule.id)

            chain = await AuditService(session).verify_chain()
            assert chain.is_valid is True

            stub = _MaintenanceStubConnector([due_payload], settings)
            ingestion = IngestionService(session=session, settings=settings, connectors=[stub])
            await ingestion.sync()

            persisted = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-TTL-DUE-1")
                )
            ).scalar_one()
            assert persisted.queue_type == QueueType.TRIAGE.value
            assert persisted.historical_factor_score == 0
            assert persisted.matched_rule_id is None
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_expected_queue_lists_ttl_and_reopen_endpoint_moves_alert_to_triage(
    clean_ttl_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        ingestion_mock_mode=True,
    )
    app = create_app(settings=settings)

    payload: dict[str, Any] = {
        "id": "WZ-EXP-REOPEN-1",
        "timestamp": "2026-11-25T10:30:00Z",
        "rule": {
            "id": "99300",
            "level": 9,
            "description": "Scheduled vulnerability check",
            "groups": ["scanner"],
        },
        "agent": {"name": "srv-app-02", "ip": "10.50.1.20"},
    }
    fp_hash = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="99300",
        category="scanner",
        title="Scheduled vulnerability check",
    )

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            user = User(
                username="exp.eng",
                email="exp.eng@hubsoar.local",
                display_name="Expected Queue Engineer",
                role=UserRole.DETECTION_ENGINEER.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="exp-eng",
            )
            session.add(user)
            await session.flush()

            l1 = Layer1LearningService(session)
            active_rule = await l1.create_rule(
                fingerprint_hash=fp_hash,
                source_tool=SourceTool.WAZUH,
                rule_name="wazuh:99300 - Vuln scanner",
                pattern_summary=build_pattern_summary(
                    source_tool=SourceTool.WAZUH,
                    rule_id="99300",
                    category="scanner",
                    title="Scheduled vulnerability check",
                ),
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Approved 30d scanner rule.",
                ttl_days=30,
                created_by=user.id,
                approved_by=user.id,
                status=LearnedRuleStatus.ACTIVE,
            )
            await session.commit()

            stub = _MaintenanceStubConnector([payload], settings)
            ingestion = IngestionService(session=session, settings=settings, connectors=[stub])
            await ingestion.sync()

            alert = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-EXP-REOPEN-1")
                )
            ).scalar_one()
            assert alert.queue_type == QueueType.EXPECTED_BASELINE.value
            assert alert.risk_score == 18
            alert_id = alert.id

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_expected = await client.get("/api/v1/alerts/expected")
            assert r_expected.status_code == 200
            exp_body = r_expected.json()
            assert exp_body["total"] == 1
            item = exp_body["items"][0]
            assert item["id"] == str(alert_id)
            assert item["queue_type"] == QueueType.EXPECTED_BASELINE.value
            assert item["matched_rule_id"] == str(active_rule.id)
            assert item["matched_rule_name"] == "wazuh:99300 - Vuln scanner"
            assert item["matched_rule_expires_at"] is not None
            assert item["matched_rule_ttl_remaining_days"] >= 29

            r_reopen = await client.post(
                f"/api/v1/alerts/{alert_id}/reopen",
                json={
                    "justification": (
                        "Observed outside authorized change window; escalating to triage."
                    )
                },
            )
            assert r_reopen.status_code == 200
            reopened_body = r_reopen.json()
            assert reopened_body["alert"]["queue_type"] == QueueType.TRIAGE.value
            assert reopened_body["alert"]["status"] == AlertStatus.REOPENED.value
            assert reopened_body["alert"]["historical_factor_score"] == 0
            assert reopened_body["alert"]["matched_rule_id"] is None
            assert reopened_body["alert"]["risk_score"] == 48
            assert reopened_body["triage_entry"]["previous_queue"] == "expected_baseline"
            assert reopened_body["triage_entry"]["new_queue"] == "triage"

            # Second reopen attempt on active triage alert must return 409 Conflict
            r_second = await client.post(
                f"/api/v1/alerts/{alert_id}/reopen",
                json={"justification": "Duplicate reopen request must be rejected cleanly."},
            )
            assert r_second.status_code == 409

            r_not_found = await client.post(
                f"/api/v1/alerts/{uuid.uuid4()}/reopen",
                json={"justification": "Missing alert UUID reopen must return HTTP 404."},
            )
            assert r_not_found.status_code == 404

        async with AsyncSession(engine, expire_on_commit=False) as session:
            history_rows = list(
                (
                    await session.scalars(
                        select(TriageHistory).where(TriageHistory.alert_id == alert_id)
                    )
                ).all()
            )
            assert len(history_rows) == 1
            assert history_rows[0].action == "reopen"

            chain = await AuditService(session).verify_chain()
            assert chain.is_valid is True
    finally:
        await engine.dispose()
