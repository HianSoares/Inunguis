"""pgvector similarity service with safe heuristic fallback for closed historical alerts."""

import uuid
from typing import Literal

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import AlertSeverity, SourceTool, TriageClassification
from app.repositories.alert_repo import AlertRepository
from app.repositories.embedding_repo import EmbeddingRepository, SimilarAlertMatchRow
from app.schemas.alert import SimilarAlertItem, SimilarAlertsResponse
from app.services.embeddings import EmbeddingService
from app.services.learning_layer2 import (
    DEFAULT_MIN_SIMILAR_CASES,
    DEFAULT_SIMILARITY_THRESHOLD,
    Layer2LearningService,
)

logger = structlog.get_logger(__name__)

_EVALUATION_CANDIDATE_LIMIT = 25


class SimilarityAlertNotFoundError(LookupError):
    """Raised when querying similar closed alerts for an unknown alert UUID."""


class SimilarityService:
    """Query pgvector cosine similarity on closed alerts with safe heuristic fallback."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        embedding_service: EmbeddingService | None = None,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        min_similar_cases: int = DEFAULT_MIN_SIMILAR_CASES,
    ) -> None:
        self._session = session
        self._alert_repo = AlertRepository(session)
        self._embedding_repo = EmbeddingRepository(session)
        self._embedding_service = embedding_service or EmbeddingService()
        self._similarity_threshold = similarity_threshold
        self._min_similar_cases = min_similar_cases

    @staticmethod
    def _to_item(
        row: SimilarAlertMatchRow,
        *,
        match_type: Literal["vector", "heuristic"],
    ) -> SimilarAlertItem:
        classification = TriageClassification(row.classification)
        closed_by = row.analyst_display_name or row.analyst_username
        return SimilarAlertItem(
            alert_id=row.alert_id,
            external_alert_id=row.external_alert_id,
            source_tool=SourceTool(row.source_tool),
            title=row.title,
            category=row.category,
            severity=AlertSeverity(row.severity),
            risk_score=row.risk_score,
            similarity_score=row.similarity_score,
            classification=classification,
            justification=row.justification,
            analyst_username=row.analyst_username,
            analyst_display_name=row.analyst_display_name,
            triaged_at=row.triaged_at,
            event_timestamp=row.event_timestamp,
            id=row.alert_id,
            external_id=row.external_alert_id,
            resolution=classification,
            closing_note=row.justification,
            closed_by=closed_by,
            closed_at=row.closed_at or row.triaged_at,
            match_type=match_type,
        )

    async def get_similar_alerts(
        self,
        alert_id: uuid.UUID,
        *,
        limit: int = 5,
        min_similarity: float = 0.5,
    ) -> SimilarAlertsResponse:
        """Return Top-K closest closed alerts via pgvector cosine distance or heuristic fallback."""
        alert = await self._alert_repo.get_by_id(alert_id)
        if alert is None:
            raise SimilarityAlertNotFoundError(f"Alert {alert_id} not found.")

        model_name = self._embedding_service.model_name
        vector_matches: list[SimilarAlertMatchRow] = []
        threshold_matches: list[SimilarAlertMatchRow] = []

        try:
            existing = await self._embedding_repo.get_by_alert_id(alert_id)
            if existing is not None:
                query_vector = [float(val) for val in existing.embedding]
                model_name = existing.model_name
            else:
                query_vector, _ = self._embedding_service.embed_alert(alert)

            vector_matches = await self._embedding_repo.find_similar_triaged_alerts(
                exclude_alert_id=alert_id,
                query_vector=query_vector,
                limit=limit,
                min_similarity=min_similarity,
            )
            if min_similarity <= self._similarity_threshold and len(vector_matches) < limit:
                threshold_matches = vector_matches
            else:
                threshold_matches = await self._embedding_repo.find_similar_triaged_alerts(
                    exclude_alert_id=alert_id,
                    query_vector=query_vector,
                    limit=_EVALUATION_CANDIDATE_LIMIT,
                    min_similarity=self._similarity_threshold,
                )
        except Exception as exc:
            logger.warning(
                "similarity_vector_query_fallback",
                alert_id=str(alert_id),
                error_type=type(exc).__name__,
            )
            vector_matches = []
            threshold_matches = []

        if vector_matches:
            high_benign_count, high_tp_count = Layer2LearningService._count_precedents(
                threshold_matches,
                threshold=self._similarity_threshold,
            )
            items = [self._to_item(row, match_type="vector") for row in vector_matches]
            return SimilarAlertsResponse(
                alert_id=alert_id,
                model_name=model_name,
                match_type="vector",
                items=items,
                total=len(items),
                layer2_soft_reduction_eligible=(
                    high_benign_count >= self._min_similar_cases and high_tp_count == 0
                ),
                matching_benign_count=high_benign_count,
            )

        heuristic_matches = await self._embedding_repo.find_heuristic_similar_closed_alerts(
            exclude_alert_id=alert_id,
            rule_id=alert.rule_id,
            category=alert.category,
            source_tool=alert.source_tool,
            limit=limit,
        )
        items = [self._to_item(row, match_type="heuristic") for row in heuristic_matches]
        response_type: Literal["vector", "heuristic", "none"] = (
            "heuristic" if items else "none"
        )
        return SimilarAlertsResponse(
            alert_id=alert_id,
            model_name=model_name,
            match_type=response_type,
            items=items,
            total=len(items),
            layer2_soft_reduction_eligible=False,
            matching_benign_count=0,
        )
