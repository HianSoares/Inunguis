"""Ingestion orchestration service coordinating connectors, storage, and state reconciliation."""

from collections.abc import Sequence
from datetime import UTC, datetime

import structlog
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors import BaseConnector, ConnectorError, build_connectors
from app.core.config import Settings
from app.models.enums import (
    AlertStatus,
    AuditActorType,
    QueueType,
    SourceTool,
    TriageAction,
)
from app.repositories import AlertRepository
from app.schemas.ingestion import SourceSyncSummary, SyncResponse
from app.services.audit_service import AuditService
from app.services.correlation import CorrelationService
from app.services.learning_layer1 import Layer1LearningService
from app.services.learning_layer2 import Layer2LearningService
from app.services.spike_detector import SpikeDetectorService

logger = structlog.get_logger(__name__)


class IngestionService:
    """Coordinate fetching, normalizing, storing, and reconciling alerts with fault isolation."""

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
        self._audit_service = AuditService(session)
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

    async def _reconcile_missing_alerts(
        self,
        source_tool: SourceTool,
        remote_external_ids: set[str],
    ) -> int:
        """Close local active alerts no longer returned as open by the authoritative source."""
        active_alerts = await self._repo.list_active_alerts_for_source(source_tool)
        stale_alerts = [
            alert
            for alert in active_alerts
            if alert.external_alert_id not in remote_external_ids
        ]
        if not stale_alerts:
            return 0

        reconciler_user = await self._repo.get_or_create_system_reconciler()
        now = datetime.now(tz=UTC)
        reason = f"Fechado remotamente na origem ({source_tool.value})"

        for alert in stale_alerts:
            previous_status = alert.status
            queue = QueueType(alert.queue_type)
            alert.status = AlertStatus.CLOSED.value
            alert.closed_at = now

            await self._repo.add_triage_history(
                alert_id=alert.id,
                analyst_id=reconciler_user.id,
                action=TriageAction.CLOSE,
                classification=None,
                justification=reason,
                previous_queue=queue,
                new_queue=queue,
                created_at=now,
            )
            await self._audit_service.record_event(
                actor_type=AuditActorType.WORKER,
                actor_id=None,
                action="alert.reconcile.auto_close",
                target_type="alert",
                target_id=str(alert.id),
                details={
                    "source_tool": source_tool.value,
                    "external_alert_id": alert.external_alert_id,
                    "previous_status": previous_status,
                    "new_status": AlertStatus.CLOSED.value,
                    "reason": reason,
                },
                created_at=now,
            )

        logger.info(
            "ingestion_state_reconciled",
            source_tool=source_tool.value,
            auto_closed=len(stale_alerts),
            remote_open_count=len(remote_external_ids),
        )
        return len(stale_alerts)

    async def sync(self, sources: list[SourceTool] | None = None) -> SyncResponse:
        """Execute ingestion across selected connectors, isolating per-source failures."""
        selected = set(sources) if sources else None
        summaries: list[SourceSyncSummary] = []
        total_fetched = 0
        total_created = 0
        total_deduplicated = 0
        total_auto_closed = 0

        for connector in self._connectors:
            if selected is not None and connector.source_tool not in selected:
                continue

            if not self._settings.ingestion_mock_mode and not connector.is_configured():
                logger.info(
                    "ingestion_connector_skipped_unconfigured",
                    source_tool=connector.source_tool.value,
                )
                summaries.append(
                    SourceSyncSummary(
                        source_tool=connector.source_tool,
                        status="skipped",
                    )
                )
                continue

            try:
                normalized_alerts = await connector.fetch_normalized_alerts()
                created = 0
                deduplicated = 0
                remote_external_ids: set[str] = set()

                for alert_input in normalized_alerts:
                    remote_external_ids.add(alert_input.external_alert_id)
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

                auto_closed = 0
                if (
                    not self._settings.ingestion_mock_mode
                    and connector.supports_state_reconciliation
                ):
                    auto_closed = await self._reconcile_missing_alerts(
                        connector.source_tool,
                        remote_external_ids,
                    )

                await self._session.commit()
                fetched = len(normalized_alerts)
                total_fetched += fetched
                total_created += created
                total_deduplicated += deduplicated
                total_auto_closed += auto_closed

                summaries.append(
                    SourceSyncSummary(
                        source_tool=connector.source_tool,
                        status="ok",
                        fetched=fetched,
                        created=created,
                        deduplicated=deduplicated,
                        auto_closed=auto_closed,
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
            total_auto_closed=total_auto_closed,
            sources=summaries,
        )
