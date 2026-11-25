"""Unit and live PostgreSQL/pgvector integration tests for Layer 2 semantic learning."""

import math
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
    EMBEDDING_DIMENSION,
    Alert,
    AlertEmbedding,
    LearnedRule,
    LearnedRuleStatus,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.repositories import AlertRepository
from app.schemas.alert import TriageRequest
from app.schemas.ocsf import NormalizedAlertInput
from app.services.embeddings import EmbeddingService, LocalDeterministicEmbedder
from app.services.ingestion_service import IngestionService
from app.services.learning_layer2 import (
    LAYER2_HISTORICAL_FACTOR,
    Layer2LearningService,
)
from app.services.normalizer import AlertNormalizer
from app.services.triage_service import TriageService

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


class _StubWazuhConnector(BaseConnector):
    source_tool = SourceTool.WAZUH

    def __init__(self, payloads: list[dict[str, Any]], settings: Settings) -> None:
        super().__init__(settings)
        self._payloads = payloads

    def _get_base_url(self) -> str:
        return "https://wazuh.corp.example"

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        return self._payloads

    async def fetch_normalized_alerts(self) -> list[NormalizedAlertInput]:
        return [self._normalizer.normalize(self.source_tool, item) for item in self._payloads]


def _make_scanner_payload(
    alert_num: int,
    *,
    host: str,
    pid: int,
    port: int,
    rule_id: str | None = None,
) -> dict[str, Any]:
    return {
        "id": f"WZ-L2-{alert_num}",
        "timestamp": "2026-11-25T10:00:00Z",
        "rule": {
            "id": rule_id or f"99{100 + alert_num}",
            "level": 8,
            "description": (
                f"Scheduled compliance vulnerability scanner pid={pid} port={port} on {host}"
            ),
            "groups": ["baseline_maintenance", "vulnerability_scanner"],
        },
        "agent": {"name": host, "ip": f"10.30.1.{10 + alert_num}"},
    }


def test_local_embedder_produces_normalized_384_vector_deterministically() -> None:
    service = EmbeddingService(LocalDeterministicEmbedder())
    text = "Scheduled compliance vulnerability scanner pid=4102 port=55123"
    vec_a = service.embed_text(text)
    vec_b = service.embed_text(text)

    assert len(vec_a) == EMBEDDING_DIMENSION
    assert vec_a == vec_b
    norm = math.sqrt(sum(v * v for v in vec_a))
    assert math.isclose(norm, 1.0, rel_tol=1e-6)


def test_local_embedder_high_similarity_for_variants_and_low_for_unrelated() -> None:
    service = EmbeddingService(LocalDeterministicEmbedder())
    normalizer = AlertNormalizer()

    def _to_orm(payload: dict[str, Any]) -> Alert:
        item = normalizer.normalize(SourceTool.WAZUH, payload)
        return Alert(
            id=uuid.uuid4(),
            source_tool=item.source_tool.value,
            external_alert_id=item.external_alert_id,
            rule_id=item.rule_id,
            fingerprint_hash="0" * 64,
            title=item.title,
            description=item.description,
            category=item.category,
            severity=item.severity.value,
            base_severity_score=25,
            asset_criticality_score=12,
            correlation_bonus_score=0,
            historical_factor_score=0,
            risk_score=37,
            queue_type=QueueType.TRIAGE.value,
            mitre_tactics=list(item.mitre_tactics),
            mitre_techniques=list(item.mitre_techniques),
            normalized_ocsf=dict(item.normalized_ocsf),
            raw_payload=dict(item.raw_payload),
            event_timestamp=item.event_timestamp,
        )

    alert_ref = _to_orm(_make_scanner_payload(1, host="srv-app-01", pid=1101, port=51001))
    alert_var = _to_orm(_make_scanner_payload(2, host="srv-app-02", pid=2202, port=52002))
    unrelated = _to_orm(
        {
            "id": "WZ-UNREL-1",
            "timestamp": "2026-11-25T10:05:00Z",
            "rule": {
                "id": "5501",
                "level": 12,
                "description": "Possible LSASS credential dumping detected via memory access",
                "groups": ["credential_access"],
                "mitre": {"tactic": ["Credential Access"], "id": ["T1003.001"]},
            },
            "agent": {"name": "dc-core-01", "ip": "10.0.0.5"},
        }
    )

    vec_ref, _ = service.embed_alert(
        alert_ref,
        classification=TriageClassification.BENIGN_EXPECTED,
        justification=(
            "Approved Qualys scheduled maintenance window running on application servers."
        ),
    )
    vec_var, _ = service.embed_alert(alert_var)
    vec_unrel, _ = service.embed_alert(unrelated)

    sim_same_family = service.cosine_similarity(vec_ref, vec_var)
    sim_unrelated = service.cosine_similarity(vec_var, vec_unrel)
    assert sim_same_family >= 0.88
    assert sim_unrelated < 0.50


async def test_similar_alerts_endpoint_returns_503_and_validates_query_params() -> None:
    app_no_db = create_app(settings=Settings(_env_file=None, app_env="test", database_url=None))
    alert_id = uuid.uuid4()
    async with AsyncClient(
        transport=ASGITransport(app=app_no_db),
        base_url="http://test",
    ) as client:
        r_503 = await client.get(f"/api/v1/alerts/{alert_id}/similar")
        r_bad_limit = await client.get(f"/api/v1/alerts/{alert_id}/similar?limit=0")
        r_bad_sim = await client.get(f"/api/v1/alerts/{alert_id}/similar?min_similarity=1.5")

    assert r_503.status_code == 503
    assert r_bad_limit.status_code == 422
    assert r_bad_sim.status_code == 422


@pytest.fixture
async def clean_layer2_db() -> AsyncIterator[None]:
    """Truncate operational tables around live PG16 + pgvector Layer 2 tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    stmt = (
        "TRUNCATE TABLE audit_logs, triage_history, alert_embeddings, incident_alerts, "
        "incidents, alert_entities, alerts, learned_rules, entities, users "
        "RESTART IDENTITY CASCADE"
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
    reason="Requires live PostgreSQL/pgvector DATABASE_URL with migrated schema.",
)
async def test_layer2_soft_reduction_and_similar_alerts_endpoint(
    clean_layer2_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        ingestion_mock_mode=True,
    )

    try:
        # 1. Ingest and close 3 variant scanner alerts (distinct rule_ids -> Layer 1 cannot trigger)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            alert_repo = AlertRepository(session)
            closed_ids: list[uuid.UUID] = []
            for idx in range(1, 4):
                norm = normalizer.normalize(
                    SourceTool.WAZUH,
                    _make_scanner_payload(
                        idx,
                        host=f"srv-app-0{idx}",
                        pid=3000 + idx,
                        port=54000 + idx,
                    ),
                )
                res = await alert_repo.ingest_alert(norm)
                closed_ids.append(res.alert_id)
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            triage = TriageService(session)
            for idx, alert_id in enumerate(closed_ids):
                cls = (
                    TriageClassification.BENIGN_EXPECTED
                    if idx < 2
                    else TriageClassification.FALSE_POSITIVE
                )
                await triage.triage_alert(
                    alert_id,
                    TriageRequest(
                        action=TriageAction.CLOSE,
                        classification=cls,
                        justification=(
                            f"Confirmed internal security compliance scan #{idx + 1} "
                            "approved by Change Advisory Board."
                        ),
                    ),
                )

        # 2. Ingest 4th similar alert via IngestionService -> triggers Layer 2 soft reduction
        async with AsyncSession(engine, expire_on_commit=False) as session:
            stub = _StubWazuhConnector(
                [
                    _make_scanner_payload(
                        4,
                        host="srv-app-04",
                        pid=9876,
                        port=61234,
                    )
                ],
                settings,
            )
            ingestion = IngestionService(session=session, settings=settings, connectors=[stub])
            await ingestion.sync()

            target = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-L2-4")
                )
            ).scalar_one()
            emb = (
                await session.execute(
                    select(AlertEmbedding).where(AlertEmbedding.alert_id == target.id)
                )
            ).scalar_one()

            assert len(emb.embedding) == EMBEDDING_DIMENSION
            assert target.queue_type == QueueType.TRIAGE.value
            assert target.historical_factor_score == LAYER2_HISTORICAL_FACTOR
            expected_score = (
                target.base_severity_score
                + target.asset_criticality_score
                + target.correlation_bonus_score
                - LAYER2_HISTORICAL_FACTOR
            )
            assert target.risk_score == expected_score
            target_id = target.id

        # 3. Query GET /api/v1/alerts/{id}/similar ("Memória do SOC")
        app = create_app(settings=settings)
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            resp = await client.get(
                f"/api/v1/alerts/{target_id}/similar?limit=5&min_similarity=0.5"
            )

        assert resp.status_code == 200
        body = resp.json()
        assert body["alert_id"] == str(target_id)
        assert body["total"] == 3
        assert body["matching_benign_count"] == 3
        assert body["layer2_soft_reduction_eligible"] is True
        items = body["items"]
        assert len(items) == 3
        for item in items:
            assert item["similarity_score"] >= 0.88
            assert item["classification"] in {"benign_expected", "false_positive"}
            assert item["analyst_username"] is not None
            assert "Change Advisory Board" in item["justification"]
        # Ordered descending by similarity_score
        scores = [item["similarity_score"] for item in items]
        assert scores == sorted(scores, reverse=True)
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL/pgvector DATABASE_URL with migrated schema.",
)
async def test_layer2_blocks_soft_reduction_when_similar_true_positive_exists(
    clean_layer2_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        ingestion_mock_mode=True,
    )

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            alert_repo = AlertRepository(session)
            alert_ids: list[uuid.UUID] = []
            for idx in range(1, 5):
                norm = normalizer.normalize(
                    SourceTool.WAZUH,
                    _make_scanner_payload(
                        idx + 10,
                        host=f"srv-db-0{idx}",
                        pid=4000 + idx,
                        port=55000 + idx,
                    ),
                )
                res = await alert_repo.ingest_alert(norm)
                alert_ids.append(res.alert_id)
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            triage = TriageService(session)
            for idx in range(3):
                await triage.triage_alert(
                    alert_ids[idx],
                    TriageRequest(
                        action=TriageAction.CLOSE,
                        classification=TriageClassification.BENIGN_EXPECTED,
                        justification="Previously treated as routine automated inventory scan.",
                    ),
                )
            await triage.triage_alert(
                alert_ids[3],
                TriageRequest(
                    action=TriageAction.CLOSE,
                    classification=TriageClassification.TRUE_POSITIVE,
                    justification="Unauthorized attacker spoofed scanner user agent.",
                ),
            )

        async with AsyncSession(engine, expire_on_commit=False) as session:
            stub = _StubWazuhConnector(
                [_make_scanner_payload(19, host="srv-db-05", pid=9090, port=60909)],
                settings,
            )
            ingestion = IngestionService(session=session, settings=settings, connectors=[stub])
            await ingestion.sync()

            persisted = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-L2-19")
                )
            ).scalar_one()
            assert persisted.historical_factor_score == 0
            assert persisted.queue_type == QueueType.TRIAGE.value

            memory = await Layer2LearningService(session).get_similar_alerts(persisted.id)
            assert memory.matching_benign_count == 3
            assert memory.layer2_soft_reduction_eligible is False
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL/pgvector DATABASE_URL with migrated schema.",
)
async def test_layer2_never_overrides_layer1_or_spike_and_returns_404_for_missing_alert(
    clean_layer2_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        ingestion_mock_mode=True,
    )
    normalizer = AlertNormalizer()

    try:
        # Seed 3 closed benign precedents with identical rule_id so Layer 2 threshold is met.
        async with AsyncSession(engine, expire_on_commit=False) as session:
            alert_repo = AlertRepository(session)
            rule_id = "99911"
            seed_ids: list[uuid.UUID] = []
            for idx in range(1, 4):
                norm = normalizer.normalize(
                    SourceTool.WAZUH,
                    _make_scanner_payload(
                        idx + 30,
                        host="srv-cron-01",
                        pid=5000 + idx,
                        port=57000 + idx,
                        rule_id=rule_id,
                    ),
                )
                res = await alert_repo.ingest_alert(norm)
                seed_ids.append(res.alert_id)
            await session.commit()

        async with AsyncSession(engine, expire_on_commit=False) as session:
            triage = TriageService(session)
            for alert_id in seed_ids:
                await triage.triage_alert(
                    alert_id,
                    TriageRequest(
                        action=TriageAction.CLOSE,
                        classification=TriageClassification.BENIGN_EXPECTED,
                        justification="Scheduled cron vulnerability scan verified by infra.",
                    ),
                )

            # Promote the generated Layer 1 rule to ACTIVE so Layer 1 routes to expected_baseline.
            rule = (await session.execute(select(LearnedRule))).scalar_one()
            now = datetime.now(tz=UTC)
            rule.status = LearnedRuleStatus.ACTIVE.value
            rule.activated_at = now
            rule.expires_at = now + timedelta(days=30)
            await session.commit()
            assert rule.status == LearnedRuleStatus.ACTIVE.value

        # Ingest matching alert -> Layer 1 sets historical_factor=30 & expected_baseline;
        # Layer 2 must index it without downgrading 30 -> 15 or altering queue_type.
        async with AsyncSession(engine, expire_on_commit=False) as session:
            stub = _StubWazuhConnector(
                [
                    _make_scanner_payload(
                        34,
                        host="srv-cron-01",
                        pid=9111,
                        port=59111,
                        rule_id="99911",
                    )
                ],
                settings,
            )
            await IngestionService(session=session, settings=settings, connectors=[stub]).sync()
            l1_alert = (
                await session.execute(
                    select(Alert).where(Alert.external_alert_id == "WZ-L2-34")
                )
            ).scalar_one()
            assert l1_alert.queue_type == QueueType.EXPECTED_BASELINE.value
            assert l1_alert.historical_factor_score == 30

            # Also verify a spike-flagged alert keeps score >= 85 and historical_factor == 0.
            spike_norm = normalizer.normalize(
                SourceTool.WAZUH,
                _make_scanner_payload(
                    35,
                    host="srv-cron-02",
                    pid=9222,
                    port=59222,
                    rule_id="99912",
                ),
            )
            spike_res = await AlertRepository(session).ingest_alert(spike_norm)
            spike_alert = await AlertRepository(session).get_by_id(spike_res.alert_id)
            assert spike_alert is not None
            spike_alert.spike_detected = True
            spike_alert.historical_factor_score = 0
            spike_alert.risk_score = 85
            await session.flush()

            l2_outcome = await Layer2LearningService(session).evaluate_and_index_ingested_alert(
                spike_alert.id
            )
            assert l2_outcome is not None
            assert l2_outcome.embedded is True
            assert l2_outcome.soft_reduction_applied is False
            assert spike_alert.risk_score == 85
            assert spike_alert.historical_factor_score == 0
            await session.commit()

        # Verify 404 on missing alert UUID
        app = create_app(settings=settings)
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            r_404 = await client.get(f"/api/v1/alerts/{uuid.uuid4()}/similar")
        assert r_404.status_code == 404
    finally:
        await engine.dispose()
