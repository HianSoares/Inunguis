"""Unit tests for pgvector SimilarityService, self-exclusion, and heuristic fallback."""

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

from httpx import ASGITransport, AsyncClient

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings
from app.main import create_app
from app.models.enums import AlertSeverity, SourceTool, TriageClassification, UserRole
from app.repositories.embedding_repo import SimilarAlertMatchRow
from app.services.embeddings import EmbeddingService, LocalDeterministicEmbedder
from app.services.similarity_service import (
    SimilarityAlertNotFoundError,
    SimilarityService,
)


class _DummySession:
    pass


def _make_alert(alert_id: uuid.UUID) -> SimpleNamespace:
    now = datetime.now(tz=UTC)
    return SimpleNamespace(
        id=alert_id,
        source_tool=SourceTool.QRADAR.value,
        external_alert_id="QR-OFF-900",
        rule_id="QR-RULE-100",
        title="Suspicious PowerShell Encoded Command",
        description="Encoded PowerShell execution observed on endpoint.",
        category="Execution",
        severity=AlertSeverity.HIGH.value,
        mitre_tactics=["TA0002"],
        mitre_techniques=["T1059.001"],
        event_timestamp=now,
    )


async def test_similarity_service_returns_ordered_vector_cases_and_excludes_self() -> None:
    target_id = uuid.uuid4()
    other_1 = uuid.uuid4()
    other_2 = uuid.uuid4()
    now = datetime.now(tz=UTC)

    captured_exclude: list[uuid.UUID] = []

    class _DummyAlertRepo:
        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return _make_alert(target_id) if requested_id == target_id else None

    class _DummyEmbeddingRepo:
        async def get_by_alert_id(self, _alert_id: uuid.UUID) -> Any:
            return SimpleNamespace(
                embedding=[0.1] * 384,
                model_name="local-hash-384",
            )

        async def find_similar_triaged_alerts(
            self,
            *,
            exclude_alert_id: uuid.UUID,
            query_vector: list[float],
            limit: int = 5,
            min_similarity: float = 0.0,
        ) -> list[SimilarAlertMatchRow]:
            _ = (query_vector, limit, min_similarity)
            captured_exclude.append(exclude_alert_id)
            return [
                SimilarAlertMatchRow(
                    alert_id=other_1,
                    external_alert_id="QR-OFF-810",
                    source_tool=SourceTool.QRADAR.value,
                    title="Scheduled PowerShell Admin Script",
                    category="Execution",
                    severity=AlertSeverity.MEDIUM.value,
                    risk_score=37,
                    similarity_score=0.94,
                    classification=TriageClassification.FALSE_POSITIVE.value,
                    justification="Script assinado de manutenção.",
                    analyst_username="analista.n2",
                    analyst_display_name="Ana N2",
                    triaged_at=now - timedelta(days=2),
                    event_timestamp=now - timedelta(days=2),
                    closed_at=now - timedelta(days=2),
                ),
                SimilarAlertMatchRow(
                    alert_id=other_2,
                    external_alert_id="TV1-2026-44",
                    source_tool=SourceTool.TREND_VISION_ONE.value,
                    title="PowerShell Base64 Encoded Payload",
                    category="Execution",
                    severity=AlertSeverity.HIGH.value,
                    risk_score=78,
                    similarity_score=0.86,
                    classification=TriageClassification.TRUE_POSITIVE.value,
                    justification="Host isolado após detecção de loader.",
                    analyst_username="analista.n1",
                    analyst_display_name=None,
                    triaged_at=now - timedelta(days=5),
                    event_timestamp=now - timedelta(days=5),
                    closed_at=now - timedelta(days=5),
                ),
            ]

    service = SimilarityService(
        _DummySession(),  # type: ignore[arg-type]
        embedding_service=EmbeddingService(LocalDeterministicEmbedder()),
    )
    service._alert_repo = _DummyAlertRepo()  # type: ignore[assignment]
    service._embedding_repo = _DummyEmbeddingRepo()  # type: ignore[assignment]

    response = await service.get_similar_alerts(target_id, limit=5, min_similarity=0.5)

    assert captured_exclude == [target_id]
    assert response.match_type == "vector"
    assert response.total == 2
    assert [item.similarity_score for item in response.items] == [0.94, 0.86]
    assert all(item.alert_id != target_id for item in response.items)
    assert response.items[0].id == other_1
    assert response.items[0].external_id == "QR-OFF-810"
    assert response.items[0].resolution == TriageClassification.FALSE_POSITIVE
    assert response.items[0].closing_note == "Script assinado de manutenção."
    assert response.items[0].closed_by == "Ana N2"
    assert response.items[0].closed_at is not None
    assert response.items[0].match_type == "vector"
    assert response.items[1].closed_by == "analista.n1"


async def test_similarity_service_fallback_to_heuristic_and_empty() -> None:
    target_id = uuid.uuid4()
    heuristic_id = uuid.uuid4()
    now = datetime.now(tz=UTC)

    class _DummyAlertRepo:
        async def get_by_id(self, requested_id: uuid.UUID) -> Any:
            return _make_alert(target_id) if requested_id == target_id else None

    class _FallbackEmbeddingRepo:
        async def get_by_alert_id(self, _alert_id: uuid.UUID) -> None:
            return None

        async def find_similar_triaged_alerts(self, **_kwargs: Any) -> list[SimilarAlertMatchRow]:
            return []

        async def find_heuristic_similar_closed_alerts(
            self,
            *,
            exclude_alert_id: uuid.UUID,
            rule_id: str,
            category: str,
            source_tool: str,
            limit: int = 5,
        ) -> list[SimilarAlertMatchRow]:
            assert exclude_alert_id == target_id
            assert rule_id == "QR-RULE-100"
            assert category == "Execution"
            assert source_tool == SourceTool.QRADAR.value
            assert limit == 5
            return [
                SimilarAlertMatchRow(
                    alert_id=heuristic_id,
                    external_alert_id="QR-OFF-550",
                    source_tool=SourceTool.QRADAR.value,
                    title="Same rule historical close",
                    category="Execution",
                    severity=AlertSeverity.MEDIUM.value,
                    risk_score=40,
                    similarity_score=0.78,
                    classification=TriageClassification.BENIGN_EXPECTED.value,
                    justification="Ferramenta de deploy homologada.",
                    analyst_username="soc.n2",
                    analyst_display_name="SOC N2",
                    triaged_at=now - timedelta(days=1),
                    event_timestamp=now - timedelta(days=1),
                    closed_at=now - timedelta(days=1),
                )
            ]

    service = SimilarityService(
        _DummySession(),  # type: ignore[arg-type]
        embedding_service=EmbeddingService(LocalDeterministicEmbedder()),
    )
    service._alert_repo = _DummyAlertRepo()  # type: ignore[assignment]
    service._embedding_repo = _FallbackEmbeddingRepo()  # type: ignore[assignment]

    fallback_res = await service.get_similar_alerts(target_id, limit=5)
    assert fallback_res.match_type == "heuristic"
    assert fallback_res.total == 1
    assert fallback_res.items[0].match_type == "heuristic"
    assert fallback_res.items[0].resolution == TriageClassification.BENIGN_EXPECTED

    # Vector query exception + empty heuristic -> clean empty list without raising
    class _EmptyAndVectorErrorRepo(_FallbackEmbeddingRepo):
        async def find_similar_triaged_alerts(self, **_kwargs: Any) -> list[SimilarAlertMatchRow]:
            raise RuntimeError("pgvector index unavailable")

        async def find_heuristic_similar_closed_alerts(
            self, **_kwargs: Any
        ) -> list[SimilarAlertMatchRow]:
            return []

    service._embedding_repo = _EmptyAndVectorErrorRepo()  # type: ignore[assignment]
    empty_res = await service.get_similar_alerts(target_id, limit=5)
    assert empty_res.match_type == "none"
    assert empty_res.total == 0
    assert empty_res.items == []


async def test_similar_endpoint_422_and_404_validation() -> None:
    from app.api.v1 import alerts as alerts_api
    from app.core.rbac import AuthenticatedActor

    class _FakeDb:
        is_configured = True

        async def get_session(self) -> Any:
            yield object()

    class _FakeRedis:
        client = None

    async def fake_actor(*_args: Any, **_kwargs: Any) -> AuthenticatedActor:
        return AuthenticatedActor(
            user_id=uuid.uuid4(),
            username="soc.n1",
            role=UserRole.SOC_ANALYST_N1,
        )

    async def fake_similar(
        self: SimilarityService,
        alert_id: uuid.UUID,
        **_kwargs: Any,
    ) -> Any:
        raise SimilarityAlertNotFoundError(f"Alert {alert_id} not found.")

    app = create_app(settings=Settings(_env_file=None, app_env="test"))
    app.dependency_overrides[get_db_manager] = lambda: _FakeDb()
    app.dependency_overrides[get_redis_manager] = lambda: _FakeRedis()

    orig_resolve = alerts_api.resolve_actor_for_session
    orig_similar = SimilarityService.get_similar_alerts
    alerts_api.resolve_actor_for_session = fake_actor  # type: ignore[assignment]
    SimilarityService.get_similar_alerts = fake_similar  # type: ignore[method-assign]
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            invalid_limit = await client.get(f"/api/v1/alerts/{uuid.uuid4()}/similar?limit=99")
            missing_alert = await client.get(f"/api/v1/alerts/{uuid.uuid4()}/similar?limit=5")
        assert invalid_limit.status_code == 422
        assert missing_alert.status_code == 404
    finally:
        alerts_api.resolve_actor_for_session = orig_resolve  # type: ignore[assignment]
        SimilarityService.get_similar_alerts = orig_similar  # type: ignore[method-assign]
