"""Layer 2 semantic learning service backed by pgvector HNSW and local embeddings."""

import uuid
from dataclasses import dataclass

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.embedding import AlertEmbedding
from app.models.enums import AlertSeverity, QueueType, SourceTool, TriageClassification
from app.repositories.alert_repo import AlertRepository
from app.repositories.embedding_repo import EmbeddingRepository, SimilarAlertMatchRow
from app.schemas.alert import SimilarAlertItem, SimilarAlertsResponse
from app.services.embeddings import EmbeddingService
from app.services.risk_score import RiskScoreService

logger = structlog.get_logger(__name__)

LAYER2_HISTORICAL_FACTOR = 15
DEFAULT_SIMILARITY_THRESHOLD = 0.88
DEFAULT_MIN_SIMILAR_CASES = 3
_BENIGN_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        TriageClassification.BENIGN_EXPECTED.value,
        TriageClassification.FALSE_POSITIVE.value,
    }
)
_EVALUATION_CANDIDATE_LIMIT = 25


class Layer2AlertNotFoundError(LookupError):
    """Raised when querying SOC memory for an unknown alert UUID."""


@dataclass(frozen=True, slots=True)
class Layer2EvaluationResult:
    """Outcome of indexing an alert and evaluating Layer 2 soft risk reduction."""

    embedded: bool
    soft_reduction_applied: bool
    matching_benign_count: int
    matching_tp_count: int
    historical_factor_score: int
    risk_score: int
    queue_type: QueueType


class Layer2LearningService:
    """Index alert vectors, apply non-suppressing soft reduction, and serve SOC memory."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        embedding_service: EmbeddingService | None = None,
        risk_service: RiskScoreService | None = None,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        min_similar_cases: int = DEFAULT_MIN_SIMILAR_CASES,
    ) -> None:
        self._session = session
        self._alert_repo = AlertRepository(session)
        self._embedding_repo = EmbeddingRepository(session)
        self._embedding_service = embedding_service or EmbeddingService()
        self._risk_service = risk_service or RiskScoreService()
        self._similarity_threshold = similarity_threshold
        self._min_similar_cases = min_similar_cases

    async def index_alert(
        self,
        alert: Alert,
        *,
        justification: str | None = None,
        classification: TriageClassification | None = None,
    ) -> AlertEmbedding:
        """Compute local 384-dim embedding and upsert into alert_embeddings."""
        vector, embedded_text = self._embedding_service.embed_alert(
            alert,
            justification=justification,
            classification=classification,
        )
        return await self._embedding_repo.upsert_embedding(
            alert_id=alert.id,
            embedding=vector,
            embedded_text=embedded_text,
            model_name=self._embedding_service.model_name,
        )

    async def evaluate_and_index_ingested_alert(
        self,
        alert_id: uuid.UUID,
    ) -> Layer2EvaluationResult | None:
        """Embed a newly ingested alert and apply Layer 2 soft reduction if eligible."""
        alert = await self._alert_repo.get_by_id(alert_id)
        if alert is None:
            return None

        vector, embedded_text = self._embedding_service.embed_alert(alert)
        await self._embedding_repo.upsert_embedding(
            alert_id=alert.id,
            embedding=vector,
            embedded_text=embedded_text,
            model_name=self._embedding_service.model_name,
        )

        # Preserve Spike override and Layer 1 deterministic routing untouched.
        if (
            alert.spike_detected
            or alert.queue_type != QueueType.TRIAGE.value
            or alert.historical_factor_score != 0
        ):
            return Layer2EvaluationResult(
                embedded=True,
                soft_reduction_applied=False,
                matching_benign_count=0,
                matching_tp_count=0,
                historical_factor_score=alert.historical_factor_score,
                risk_score=alert.risk_score,
                queue_type=QueueType(alert.queue_type),
            )

        matches = await self._embedding_repo.find_similar_triaged_alerts(
            exclude_alert_id=alert.id,
            query_vector=vector,
            limit=_EVALUATION_CANDIDATE_LIMIT,
            min_similarity=self._similarity_threshold,
        )
        matching_benign_count, matching_tp_count = self._count_precedents(
            matches,
            threshold=self._similarity_threshold,
        )

        soft_applied = False
        if (
            matching_benign_count >= self._min_similar_cases
            and matching_tp_count == 0
        ):
            alert.historical_factor_score = LAYER2_HISTORICAL_FACTOR
            alert.risk_score = self._risk_service.recalculate_from_components(
                base_severity_score=alert.base_severity_score,
                asset_criticality_score=alert.asset_criticality_score,
                correlation_bonus_score=alert.correlation_bonus_score,
                historical_factor_score=LAYER2_HISTORICAL_FACTOR,
                spike_detected=False,
            )
            # Layer 2 soft reduction MUST never suppress out of active triage.
            alert.queue_type = QueueType.TRIAGE.value
            await self._session.flush()
            soft_applied = True
            logger.info(
                "layer2_soft_reduction_applied",
                alert_id=str(alert.id),
                matching_benign_count=matching_benign_count,
                new_risk_score=alert.risk_score,
            )

        return Layer2EvaluationResult(
            embedded=True,
            soft_reduction_applied=soft_applied,
            matching_benign_count=matching_benign_count,
            matching_tp_count=matching_tp_count,
            historical_factor_score=alert.historical_factor_score,
            risk_score=alert.risk_score,
            queue_type=QueueType(alert.queue_type),
        )

    async def reindex_after_closure(
        self,
        alert: Alert,
        *,
        classification: TriageClassification,
        justification: str,
    ) -> AlertEmbedding:
        """Re-index a closed alert incorporating analyst classification and justification."""
        return await self.index_alert(
            alert,
            justification=justification,
            classification=classification,
        )

    async def get_similar_alerts(
        self,
        alert_id: uuid.UUID,
        *,
        limit: int = 5,
        min_similarity: float = 0.5,
    ) -> SimilarAlertsResponse:
        """Query Top-K historically triaged similar alerts without mutating state."""
        alert = await self._alert_repo.get_by_id(alert_id)
        if alert is None:
            raise Layer2AlertNotFoundError(f"Alert {alert_id} not found.")

        existing = await self._embedding_repo.get_by_alert_id(alert_id)
        if existing is not None:
            query_vector = [float(val) for val in existing.embedding]
            model_name = existing.model_name
        else:
            query_vector, _ = self._embedding_service.embed_alert(alert)
            model_name = self._embedding_service.model_name

        display_matches = await self._embedding_repo.find_similar_triaged_alerts(
            exclude_alert_id=alert_id,
            query_vector=query_vector,
            limit=limit,
            min_similarity=min_similarity,
        )

        # Evaluate soft-reduction eligibility consistently against the Layer 2 threshold.
        if min_similarity <= self._similarity_threshold and len(display_matches) < limit:
            threshold_matches = display_matches
        else:
            threshold_matches = await self._embedding_repo.find_similar_triaged_alerts(
                exclude_alert_id=alert_id,
                query_vector=query_vector,
                limit=_EVALUATION_CANDIDATE_LIMIT,
                min_similarity=self._similarity_threshold,
            )

        high_benign_count, high_tp_count = self._count_precedents(
            threshold_matches,
            threshold=self._similarity_threshold,
        )

        items = [
            SimilarAlertItem(
                alert_id=row.alert_id,
                external_alert_id=row.external_alert_id,
                source_tool=SourceTool(row.source_tool),
                title=row.title,
                category=row.category,
                severity=AlertSeverity(row.severity),
                risk_score=row.risk_score,
                similarity_score=row.similarity_score,
                classification=TriageClassification(row.classification),
                justification=row.justification,
                analyst_username=row.analyst_username,
                analyst_display_name=row.analyst_display_name,
                triaged_at=row.triaged_at,
                event_timestamp=row.event_timestamp,
            )
            for row in display_matches
        ]
        return SimilarAlertsResponse(
            alert_id=alert_id,
            model_name=model_name,
            items=items,
            total=len(items),
            layer2_soft_reduction_eligible=(
                high_benign_count >= self._min_similar_cases and high_tp_count == 0
            ),
            matching_benign_count=high_benign_count,
        )

    @staticmethod
    def _count_precedents(
        matches: list[SimilarAlertMatchRow],
        *,
        threshold: float,
    ) -> tuple[int, int]:
        benign_count = 0
        tp_count = 0
        for match in matches:
            if match.similarity_score < threshold:
                continue
            if match.classification in _BENIGN_CLASSIFICATIONS:
                benign_count += 1
            elif match.classification == TriageClassification.TRUE_POSITIVE.value:
                tp_count += 1
        return benign_count, tp_count
