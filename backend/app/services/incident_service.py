"""Domain service for querying correlated cross-tool incidents and incident triage."""

import uuid
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    AuditActorType,
    CriticalityTier,
    EntityType,
    IncidentStatus,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.models.incident import Incident
from app.repositories.alert_repo import AlertRepository
from app.repositories.incident_repo import IncidentRepository
from app.schemas.alert import TriageHistoryItem, TriageRequest
from app.schemas.incident import (
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentSummaryResponse,
    IncidentTimelineAlert,
    IncidentTriageResponse,
    SharedEntitySummary,
)
from app.services.audit_service import AuditService
from app.services.triage_service import AnalystNotFoundError


class IncidentNotFoundError(LookupError):
    """Raised when a requested incident UUID does not exist."""


class InvalidIncidentTransitionError(ValueError):
    """Raised when a triage action violates the incident status workflow."""


class IncidentService:
    """Manage correlated incident queries, timeline hydration, and triage propagation."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._incident_repo = IncidentRepository(session)
        self._alert_repo = AlertRepository(session)
        self._audit_service = AuditService(session)

    async def list_incidents(
        self,
        *,
        status: IncidentStatus | None = None,
        source_tool: SourceTool | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> IncidentListResponse:
        """Return paginated correlated incidents ordered by risk_score_max DESC."""
        incidents, total = await self._incident_repo.list_incidents(
            status=status,
            source_tool=source_tool,
            search=search,
            limit=limit,
            offset=offset,
        )
        items = [IncidentSummaryResponse.model_validate(item) for item in incidents]
        return IncidentListResponse(items=items, total=total, limit=limit, offset=offset)

    async def get_incident_detail(self, incident_id: uuid.UUID) -> IncidentDetailResponse:
        """Load full incident detail with chronological multi-tool timeline."""
        incident = await self._incident_repo.get_by_id(incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found.")
        return await self._build_detail_response(incident)

    async def triage_incident(
        self,
        incident_id: uuid.UUID,
        payload: TriageRequest,
        *,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> IncidentTriageResponse:
        """Apply a triage transition across an incident and propagate to linked alerts."""
        incident = await self._incident_repo.get_by_id(incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found.")

        self._validate_transition(
            current_status=IncidentStatus(incident.status),
            action=payload.action,
        )

        if payload.analyst_id is not None:
            analyst = await self._alert_repo.get_user_by_id(payload.analyst_id)
            if analyst is None:
                raise AnalystNotFoundError(f"Analyst {payload.analyst_id} not found.")
        else:
            analyst = await self._alert_repo.get_or_create_bootstrap_analyst()

        now = datetime.now(tz=UTC)
        if payload.action in {TriageAction.CLAIM, TriageAction.ESCALATE}:
            incident.status = IncidentStatus.IN_PROGRESS.value
        elif payload.action == TriageAction.CLOSE:
            incident.status = IncidentStatus.CLOSED.value
        elif payload.action == TriageAction.REOPEN:
            incident.status = IncidentStatus.OPEN.value
        incident.updated_at = now

        linked_alerts = await self._incident_repo.get_incident_alerts(incident.id)
        triage_entries_created = 0
        for member in linked_alerts:
            prev_queue = QueueType(member.queue_type)
            new_queue = prev_queue
            if payload.action in {TriageAction.CLAIM, TriageAction.ESCALATE}:
                if member.status != AlertStatus.CLOSED.value:
                    member.status = AlertStatus.IN_PROGRESS.value
            elif payload.action == TriageAction.CLOSE:
                member.status = AlertStatus.CLOSED.value
                member.closed_at = now
            elif payload.action == TriageAction.REOPEN:
                member.status = AlertStatus.REOPENED.value
                member.queue_type = QueueType.TRIAGE.value
                member.closed_at = None
                new_queue = QueueType.TRIAGE

            await self._incident_repo.add_incident_triage_history(
                alert_id=member.id,
                incident_id=incident.id,
                analyst_id=analyst.id,
                action=payload.action,
                classification=payload.classification,
                justification=payload.justification,
                previous_queue=prev_queue,
                new_queue=new_queue,
                created_at=now,
            )
            triage_entries_created += 1

        await self._session.flush()
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=analyst.id,
            action=f"incident.triage.{payload.action.value}",
            target_type="incident",
            target_id=str(incident.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "action": payload.action.value,
                "classification": (
                    payload.classification.value if payload.classification is not None else None
                ),
                "new_status": incident.status,
                "affected_alerts_count": len(linked_alerts),
            },
            created_at=now,
        )
        await self._session.commit()

        detail = await self._build_detail_response(incident)
        return IncidentTriageResponse(
            incident=detail,
            affected_alerts_count=len(linked_alerts),
            triage_entries_created=triage_entries_created,
        )

    async def _build_detail_response(self, incident: Incident) -> IncidentDetailResponse:
        alert_links = await self._incident_repo.get_incident_alerts_with_links(incident.id)
        shared_rows = await self._incident_repo.get_shared_entities_for_incident(incident.id)
        history_rows = await self._incident_repo.get_incident_triage_history(incident.id)

        timeline_alerts = [
            IncidentTimelineAlert(
                id=alert.id,
                source_tool=SourceTool(alert.source_tool),
                external_alert_id=alert.external_alert_id,
                title=alert.title,
                category=alert.category,
                severity=AlertSeverity(alert.severity),
                risk_score=alert.risk_score,
                status=AlertStatus(alert.status),
                spike_detected=alert.spike_detected,
                mitre_tactics=list(alert.mitre_tactics),
                mitre_techniques=list(alert.mitre_techniques),
                event_timestamp=alert.event_timestamp,
                linked_at=link.linked_at,
                correlation_reason=dict(link.correlation_reason),
            )
            for alert, link in alert_links
        ]
        shared_entities = [
            SharedEntitySummary(
                id=entity.id,
                entity_type=EntityType(entity.entity_type),
                entity_value=entity.entity_value,
                criticality_tier=CriticalityTier(entity.criticality_tier),
                is_correlatable=entity.is_correlatable,
                alert_count=alert_cnt,
            )
            for entity, alert_cnt in shared_rows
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

        return IncidentDetailResponse(
            id=incident.id,
            title=incident.title,
            status=IncidentStatus(incident.status),
            risk_score_max=incident.risk_score_max,
            source_tools=[SourceTool(t) for t in incident.source_tools],
            mitre_tactics=list(incident.mitre_tactics),
            alert_count=incident.alert_count,
            first_seen_at=incident.first_seen_at,
            last_seen_at=incident.last_seen_at,
            created_at=incident.created_at,
            updated_at=incident.updated_at,
            shared_entities=shared_entities,
            alerts=timeline_alerts,
            triage_history=history,
        )

    @staticmethod
    def _validate_transition(
        *,
        current_status: IncidentStatus,
        action: TriageAction,
    ) -> None:
        if current_status == IncidentStatus.CLOSED and action != TriageAction.REOPEN:
            raise InvalidIncidentTransitionError(
                "Closed incidents cannot be claimed, escalated, or closed again; reopen first."
            )
        if current_status != IncidentStatus.CLOSED and action == TriageAction.REOPEN:
            raise InvalidIncidentTransitionError("Only closed incidents can be reopened.")
