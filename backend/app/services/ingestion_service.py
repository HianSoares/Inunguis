"""Ingestion orchestration service coordinating connectors, reconciliation, and notifications."""

import uuid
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
from app.repositories.incident_repo import IncidentRepository
from app.schemas.ingestion import SourceSyncSummary, SyncResponse
from app.services.audit_service import AuditService
from app.services.correlation import CorrelationResult, CorrelationService
from app.services.learning_layer1 import Layer1LearningService
from app.services.learning_layer2 import Layer2LearningService
from app.services.notification_service import NotificationService
from app.services.spike_detector import SpikeDetectorService

logger = structlog.get_logger(__name__)


class IngestionService:
    """Coordinate fetching, normalizing, storing, reconciling, and notifying on alerts."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        settings: Settings,
        connectors: Sequence[BaseConnector] | None = None,
        redis_client: Redis | None = None,
        spike_detector: SpikeDetectorService | None = None,
        notification_service: NotificationService | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._connectors = (
            list(connectors) if connectors is not None else build_connectors(settings)
        )
        self._repo = AlertRepository(session)
        self._incident_repo = IncidentRepository(session)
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
        self._notification_service = notification_service or NotificationService(
            settings=settings,
            redis_client=redis_client,
        )
        self._redis_client = redis_client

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

    async def _dispatch_notifications(
        self,
        events: Sequence[tuple[uuid.UUID, CorrelationResult | None]],
    ) -> None:
        """Send non-blocking notifications for qualifying newly ingested alerts/incidents."""
        if not (self._settings.notifications_enabled and not self._settings.ingestion_mock_mode):
            return

        for alert_id, corr_result in events:
            try:
                alert = await self._repo.get_by_id(alert_id)
                if alert is None or alert.status == AlertStatus.CLOSED.value:
                    continue

                entity_rows = await self._repo.get_entities_for_alert(alert.id)
                entity_labels = [
                    f"{entity.entity_type}:{entity.entity_value}" for entity, _role in entity_rows
                ]
                await self._notification_service.notify_alert(
                    alert_id=str(alert.id),
                    title=alert.title,
                    severity=alert.severity,
                    risk_score=alert.risk_score,
                    source_tool=alert.source_tool,
                    entities=entity_labels,
                )

                if (
                    self._settings.notifications_on_cross_tool_incident
                    and corr_result is not None
                    and corr_result.correlated
                    and corr_result.distinct_tools_count >= 2
                    and corr_result.incident_id is not None
                ):
                    incident = await self._incident_repo.get_by_id(corr_result.incident_id)
                    if incident is not None:
                        await self._notification_service.notify_incident(
                            incident_id=str(incident.id),
                            title=incident.title,
                            risk_score_max=incident.risk_score_max,
                            source_tools=list(incident.source_tools),
                            entities=entity_labels,
                        )
            except Exception as exc:
                logger.warning(
                    "ingestion_notification_failed",
                    alert_id=str(alert_id),
                    error_type=type(exc).__name__,
                )

    async def _evaluate_playbooks(
        self,
        events: Sequence[tuple[uuid.UUID, CorrelationResult | None]],
    ) -> None:
        """Evaluate declarative playbooks safely for newly ingested alerts."""
        from app.services.playbook_engine import PlaybookEngine

        engine = PlaybookEngine(
            self._session,
            self._settings,
            redis_client=self._redis_client,
        )
        for alert_id, _corr_result in events:
            try:
                alert = await self._repo.get_by_id(alert_id)
                if alert is None:
                    continue
                await engine.evaluate_alert(
                    alert,
                    trigger="on_alert_created",
                    executed_by="ingestion_worker",
                    commit=True,
                )
            except Exception as exc:
                logger.warning(
                    "ingestion_playbook_evaluation_failed",
                    alert_id=str(alert_id),
                    error_type=type(exc).__name__,
                )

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
                created_events: list[tuple[uuid.UUID, CorrelationResult | None]] = []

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
                            corr_result = await self._correlation_service.correlate_alert(alert_id)
                            if not self._settings.ingestion_mock_mode and (
                                self._settings.threat_intel_enabled
                                or self._settings.ad_enrichment_enabled
                            ):
                                from app.services.enrichment_service import (
                                    AlertEnrichmentService,
                                )

                                try:
                                    await AlertEnrichmentService(
                                        self._session,
                                        self._settings,
                                        redis_client=self._redis_client,
                                    ).enrich_alert(alert_id, commit=False)
                                except Exception as exc:
                                    logger.warning(
                                        "ingestion_auto_enrichment_failed",
                                        alert_id=str(alert_id),
                                        error_type=type(exc).__name__,
                                    )
                            created_events.append((alert_id, corr_result))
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
                if (
                    created_events
                    and self._settings.playbooks_enabled
                    and not self._settings.ingestion_mock_mode
                ):
                    await self._evaluate_playbooks(created_events)
                if created_events:
                    await self._dispatch_notifications(created_events)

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
