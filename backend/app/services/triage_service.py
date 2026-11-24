"""Domain service for prioritized triage inbox queries and alert state transitions."""

import uuid
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    AuditActorType,
    CriticalityTier,
    EntityType,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.repositories.alert_repo import AlertRepository
from app.schemas.alert import (
    AlertDetailResponse,
    AlertEntitySummary,
    AlertListResponse,
    AlertSummaryResponse,
    TriageHistoryItem,
    TriageRequest,
    TriageResponse,
)
from app.services.audit_service import AuditService
from app.services.learning_layer1 import Layer1LearningService


class AlertNotFoundError(LookupError):
    """Raised when the requested alert UUID does not exist."""


class AnalystNotFoundError(LookupError):
    """Raised when an explicitly supplied analyst_id does not exist."""


class InvalidTriageTransitionError(ValueError):
    """Raised when a requested triage action violates the alert state machine."""


class TriageService:
    """Orchestrate prioritized inbox reads, alert detail hydration, and triage actions."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = AlertRepository(session)
        self._audit_service = AuditService(session)
        self._learning_layer1 = Layer1LearningService(
            session,
            audit_service=self._audit_service,
        )

    async def list_alerts(
        self,
        *,
        queue_type: QueueType | None = None,
        severity: AlertSeverity | None = None,
        source_tool: SourceTool | None = None,
        status: AlertStatus | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AlertListResponse:
        """Return paginated inbox items ordered by risk_score DESC, event_timestamp DESC."""
        alerts, total = await self._repo.list_alerts(
            queue_type=queue_type,
            severity=severity,
            source_tool=source_tool,
            status=status,
            search=search,
            limit=limit,
            offset=offset,
        )
        items = [AlertSummaryResponse.model_validate(alert) for alert in alerts]
        return AlertListResponse(items=items, total=total, limit=limit, offset=offset)

    async def get_alert_detail(self, alert_id: uuid.UUID) -> AlertDetailResponse:
        """Load full alert metadata alongside linked entities and triage history."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")
        return await self._build_detail_response(alert)

    async def triage_alert(
        self,
        alert_id: uuid.UUID,
        payload: TriageRequest,
        *,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> TriageResponse:
        """Validate state transition, update alert, and persist triage history entry."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")

        self._validate_transition(current_status=AlertStatus(alert.status), action=payload.action)

        if payload.analyst_id is not None:
            analyst = await self._repo.get_user_by_id(payload.analyst_id)
            if analyst is None:
                raise AnalystNotFoundError(f"Analyst {payload.analyst_id} not found.")
        else:
            analyst = await self._repo.get_or_create_bootstrap_analyst()

        previous_queue = QueueType(alert.queue_type)
        now = datetime.now(tz=UTC)
        new_queue = previous_queue

        if payload.action == TriageAction.CLAIM:
            alert.status = AlertStatus.IN_PROGRESS.value
        elif payload.action == TriageAction.ESCALATE:
            alert.status = AlertStatus.IN_PROGRESS.value
            alert.queue_type = QueueType.TRIAGE.value
            new_queue = QueueType.TRIAGE
        elif payload.action == TriageAction.CLOSE:
            alert.status = AlertStatus.CLOSED.value
            alert.closed_at = now
        elif payload.action == TriageAction.REOPEN:
            alert.status = AlertStatus.REOPENED.value
            alert.queue_type = QueueType.TRIAGE.value
            alert.closed_at = None
            new_queue = QueueType.TRIAGE

        entry = await self._repo.add_triage_history(
            alert_id=alert.id,
            analyst_id=analyst.id,
            action=payload.action,
            classification=payload.classification,
            justification=payload.justification,
            previous_queue=previous_queue,
            new_queue=new_queue,
            created_at=now,
        )
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=analyst.id,
            action=f"alert.triage.{payload.action.value}",
            target_type="alert",
            target_id=str(alert.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "triage_history_id": str(entry.id),
                "action": payload.action.value,
                "classification": (
                    payload.classification.value if payload.classification is not None else None
                ),
                "previous_queue": previous_queue.value,
                "new_queue": new_queue.value,
                "new_status": alert.status,
            },
            created_at=now,
        )
        if (
            payload.action == TriageAction.CLOSE
            and payload.classification
            in {TriageClassification.BENIGN_EXPECTED, TriageClassification.FALSE_POSITIVE}
        ):
            await self._learning_layer1.evaluate_candidate_after_closure(
                alert=alert,
                analyst_id=analyst.id,
                classification=payload.classification,
                justification=payload.justification,
                now=now,
            )
        await self._session.commit()

        detail = await self._build_detail_response(alert)
        entry_dto = TriageHistoryItem(
            id=entry.id,
            alert_id=entry.alert_id,
            incident_id=entry.incident_id,
            analyst_id=entry.analyst_id,
            analyst_username=analyst.username,
            action=TriageAction(entry.action),
            classification=(
                TriageClassification(entry.classification)
                if entry.classification is not None
                else None
            ),
            justification=entry.justification,
            previous_queue=QueueType(entry.previous_queue),
            new_queue=QueueType(entry.new_queue),
            created_at=entry.created_at,
        )
        return TriageResponse(alert=detail, triage_entry=entry_dto)

    async def _build_detail_response(self, alert: Alert) -> AlertDetailResponse:
        entity_rows = await self._repo.get_entities_for_alert(alert.id)
        history_rows = await self._repo.get_triage_history(alert.id)

        entities = [
            AlertEntitySummary(
                id=entity.id,
                entity_type=EntityType(entity.entity_type),
                entity_value=entity.entity_value,
                criticality_tier=CriticalityTier(entity.criticality_tier),
                is_correlatable=entity.is_correlatable,
                role=role,
            )
            for entity, role in entity_rows
        ]
        history = [
            TriageHistoryItem(
                id=row.id,
                alert_id=row.alert_id,
                incident_id=row.incident_id,
                analyst_id=row.analyst_id,
                analyst_username=username,
                action=TriageAction(row.action),
                classification=(
                    TriageClassification(row.classification)
                    if row.classification is not None
                    else None
                ),
                justification=row.justification,
                previous_queue=QueueType(row.previous_queue),
                new_queue=QueueType(row.new_queue),
                created_at=row.created_at,
            )
            for row, username in history_rows
        ]

        return AlertDetailResponse(
            id=alert.id,
            source_tool=SourceTool(alert.source_tool),
            external_alert_id=alert.external_alert_id,
            rule_id=alert.rule_id,
            fingerprint_hash=alert.fingerprint_hash,
            title=alert.title,
            description=alert.description,
            category=alert.category,
            severity=AlertSeverity(alert.severity),
            base_severity_score=alert.base_severity_score,
            asset_criticality_score=alert.asset_criticality_score,
            correlation_bonus_score=alert.correlation_bonus_score,
            historical_factor_score=alert.historical_factor_score,
            risk_score=alert.risk_score,
            queue_type=QueueType(alert.queue_type),
            status=AlertStatus(alert.status),
            spike_detected=alert.spike_detected,
            matched_rule_id=alert.matched_rule_id,
            mitre_tactics=list(alert.mitre_tactics),
            mitre_techniques=list(alert.mitre_techniques),
            normalized_ocsf=dict(alert.normalized_ocsf),
            raw_payload=dict(alert.raw_payload),
            event_timestamp=alert.event_timestamp,
            ingested_at=alert.ingested_at,
            closed_at=alert.closed_at,
            entities=entities,
            triage_history=history,
        )

    @staticmethod
    def _validate_transition(*, current_status: AlertStatus, action: TriageAction) -> None:
        if current_status == AlertStatus.CLOSED and action != TriageAction.REOPEN:
            raise InvalidTriageTransitionError(
                "Closed alerts cannot be claimed, escalated, or closed again; reopen first."
            )
        if current_status != AlertStatus.CLOSED and action == TriageAction.REOPEN:
            raise InvalidTriageTransitionError("Only closed alerts can be reopened.")
