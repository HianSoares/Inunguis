"""Ingestion orchestration service coordinating connectors and idempotent storage."""

from collections.abc import Sequence

import structlog
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors import BaseConnector, ConnectorError, build_connectors
from app.core.config import Settings
from app.models.enums import SourceTool
from app.repositories import AlertRepository
from app.schemas.ingestion import SourceSyncSummary, SyncResponse
from app.services.correlation import CorrelationService
from app.services.learning_layer1 import Layer1LearningService
from app.services.learning_layer2 import Layer2LearningService
from app.services.spike_detector import SpikeDetectorService

logger = structlog.get_logger(__name__)


class IngestionService:
    """Coordinate fetching, normalizing, and storing alerts with fault isolation."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        settings: Settings,
        connectors: Sequence[BaseConnector] | None = None,
        redis_client: Redis | None = None,
        spike_detector: SpikeDetectorService | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._connectors = (
            list(connectors) if connectors is not None else build_connectors(settings)
        )
        self._repo = AlertRepository(session)
        resolved_detector = spike_detector
        if resolved_detector is None and redis_client is not None:
            resolved_detector = SpikeDetectorService(
                redis_client=redis_client,
                window_minutes=settings.spike_window_minutes,
            )
        self._learning_layer1 = Layer1LearningService(
            session,
            spike_detector=resolved_detector,
        )
        self._learning_layer2 = Layer2LearningService(
            session,
            similarity_threshold=settings.layer2_similarity_threshold,
            min_similar_cases=settings.layer2_min_similar_cases,
        )
        self._correlation_service = CorrelationService(
            session,
            window_minutes=settings.correlation_window_minutes,
        )

    async def sync(self, sources: list[SourceTool] | None = None) -> SyncResponse:
        """Execute ingestion across selected connectors, isolating per-source failures."""
        selected = set(sources) if sources else None
        summaries: list[SourceSyncSummary] = []
        total_fetched = 0
        total_created = 0
        total_deduplicated = 0

        for connector in self._connectors:
            if selected is not None and connector.source_tool not in selected:
                continue

            try:
                normalized_alerts = await connector.fetch_normalized_alerts()
                created = 0
                deduplicated = 0
                for alert_input in normalized_alerts:
                    result = await self._repo.ingest_alert(alert_input)
                    if result.created:
                        alert_id = getattr(result, "alert_id", None)
                        if alert_id is not None:
                            await self._learning_layer1.evaluate_alert_by_id(alert_id)
                            await self._learning_layer2.evaluate_and_index_ingested_alert(
                                alert_id
                            )
                            await self._correlation_service.correlate_alert(alert_id)
                        created += 1
                    else:
                        deduplicated += 1

                await self._session.commit()
                fetched = len(normalized_alerts)
                total_fetched += fetched
                total_created += created
                total_deduplicated += deduplicated

                summaries.append(
                    SourceSyncSummary(
                        source_tool=connector.source_tool,
                        status="ok",
                        fetched=fetched,
                        created=created,
                        deduplicated=deduplicated,
                    )
                )
            except ConnectorError as exc:
                await self._session.rollback()
                logger.warning(
                    "ingestion_connector_failed",
                    source_tool=connector.source_tool.value,
                    error_type=type(exc).__name__,
                )
                summaries.append(
                    SourceSyncSummary(
                        source_tool=connector.source_tool,
                        status="error",
                        error_detail=type(exc).__name__,
                    )
                )
            except Exception as exc:
                await self._session.rollback()
                logger.error(
                    "ingestion_unexpected_failure",
                    source_tool=connector.source_tool.value,
                    error_type=type(exc).__name__,
                )
                summaries.append(
                    SourceSyncSummary(
                        source_tool=connector.source_tool,
                        status="error",
                        error_detail=type(exc).__name__,
                    )
                )

        return SyncResponse(
            mode="sync",
            mock_mode=self._settings.ingestion_mock_mode,
            total_fetched=total_fetched,
            total_created=total_created,
            total_deduplicated=total_deduplicated,
            sources=summaries,
        )
