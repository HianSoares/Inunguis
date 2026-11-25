"""Cross-tool alert correlation service with transactional locking and incident merging."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, AlertStatus, AuditActorType, Incident, IncidentStatus, QueueType
from app.repositories.alert_repo import AlertRepository
from app.repositories.incident_repo import IncidentRepository
from app.services.audit_service import AuditService
from app.services.risk_score import RiskScoreService, compute_correlation_bonus


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    """Outcome summary returned after correlating an alert across tools."""

    correlated: bool
    incident_id: uuid.UUID | None
    created_incident: bool
    merged_incident_ids: tuple[uuid.UUID, ...]
    linked_alert_count: int
    distinct_tools_count: int
    correlation_bonus_score: int
    risk_score_max: int


def _build_incident_title(alerts: Sequence[Alert], source_tools: Sequence[str]) -> str:
    """Generate a concise multi-tool title anchored on the highest-risk alert."""
    lead = max(alerts, key=lambda item: (item.risk_score, item.event_timestamp))
    tools_label = "+".join(source_tools)
    return f"[{tools_label}] {lead.title}"[:500]


class CorrelationService:
    """Correlate alerts across QRadar, Trend Vision One, and Wazuh inside a time window."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        window_minutes: int = 60,
        risk_service: RiskScoreService | None = None,
        audit_service: AuditService | None = None,
    ) -> None:
        if window_minutes < 1:
            raise ValueError("window_minutes must be >= 1.")
        self._session = session
        self._window_minutes = window_minutes
        self._alert_repo = AlertRepository(session)
        self._incident_repo = IncidentRepository(session)
        self._risk_service = risk_service or RiskScoreService()
        self._audit_service = audit_service or AuditService(session)

    async def correlate_alert(self, alert_id: uuid.UUID) -> CorrelationResult:
        """Correlate alert_id against active triage alerts sharing correlatable entities."""
        alert = await self._alert_repo.get_by_id(alert_id)
        if (
            alert is None
            or alert.queue_type != QueueType.TRIAGE.value
            or alert.status == AlertStatus.CLOSED.value
        ):
            return CorrelationResult(
                correlated=False,
                incident_id=None,
                created_incident=False,
                merged_incident_ids=(),
                linked_alert_count=0,
                distinct_tools_count=0,
                correlation_bonus_score=0,
                risk_score_max=alert.risk_score if alert is not None else 0,
            )

        # Always acquire correlation lock BEFORE AuditService's lock to prevent deadlocks.
        await self._incident_repo.acquire_correlation_lock()

        existing_link = await self._incident_repo.get_alert_incident_link(alert.id)
        if existing_link is not None:
            existing_incident = await self._incident_repo.get_by_id(existing_link.incident_id)
            linked_alerts = await self._incident_repo.get_incident_alerts(existing_link.incident_id)
            return CorrelationResult(
                correlated=True,
                incident_id=existing_link.incident_id,
                created_incident=False,
                merged_incident_ids=(),
                linked_alert_count=len(linked_alerts),
                distinct_tools_count=(
                    len(existing_incident.source_tools) if existing_incident is not None else 1
                ),
                correlation_bonus_score=alert.correlation_bonus_score,
                risk_score_max=(
                    existing_incident.risk_score_max
                    if existing_incident is not None
                    else alert.risk_score
                ),
            )

        pivot_entities = await self._incident_repo.get_correlatable_pivot_entities(alert.id)
        if not pivot_entities:
            return CorrelationResult(
                correlated=False,
                incident_id=None,
                created_incident=False,
                merged_incident_ids=(),
                linked_alert_count=0,
                distinct_tools_count=1,
                correlation_bonus_score=alert.correlation_bonus_score,
                risk_score_max=alert.risk_score,
            )

        window_delta = timedelta(minutes=self._window_minutes)
        window_start = alert.event_timestamp - window_delta
        window_end = alert.event_timestamp + window_delta

        matched_rows = await self._incident_repo.find_matching_triage_alerts_in_window(
            alert_id=alert.id,
            entity_ids=[entity.id for entity in pivot_entities],
            window_start=window_start,
            window_end=window_end,
        )
        if not matched_rows:
            return CorrelationResult(
                correlated=False,
                incident_id=None,
                created_incident=False,
                merged_incident_ids=(),
                linked_alert_count=0,
                distinct_tools_count=1,
                correlation_bonus_score=alert.correlation_bonus_score,
                risk_score_max=alert.risk_score,
            )

        matched_alerts_by_id: dict[uuid.UUID, Alert] = {}
        matched_incident_ids: list[uuid.UUID] = []
        shared_entity_pairs: set[tuple[str, str]] = set()

        for matched_alert, inc_id, entity_type, entity_value in matched_rows:
            matched_alerts_by_id[matched_alert.id] = matched_alert
            shared_entity_pairs.add((entity_type, entity_value))
            if inc_id is not None:
                matched_incident_ids.append(inc_id)

        open_incidents = await self._incident_repo.get_incidents_by_ids(matched_incident_ids)
        created_incident = False
        merged_ids: list[uuid.UUID] = []
        now = datetime.now(tz=UTC)

        shared_entities_meta = [
            {"entity_type": etype, "entity_value": evalue}
            for etype, evalue in sorted(shared_entity_pairs)
        ]
        correlation_reason = {
            "window_minutes": self._window_minutes,
            "shared_entities": shared_entities_meta,
        }

        if not open_incidents:
            candidate_alerts = [alert, *matched_alerts_by_id.values()]
            distinct_tools = sorted({item.source_tool for item in candidate_alerts})
            if len(distinct_tools) < 2:
                return CorrelationResult(
                    correlated=False,
                    incident_id=None,
                    created_incident=False,
                    merged_incident_ids=(),
                    linked_alert_count=0,
                    distinct_tools_count=len(distinct_tools),
                    correlation_bonus_score=alert.correlation_bonus_score,
                    risk_score_max=alert.risk_score,
                )

            primary_incident = await self._incident_repo.create_incident(
                Incident(
                    title=_build_incident_title(candidate_alerts, distinct_tools),
                    status=IncidentStatus.OPEN.value,
                    risk_score_max=max(item.risk_score for item in candidate_alerts),
                    source_tools=distinct_tools,
                    mitre_tactics=sorted(
                        {t for item in candidate_alerts for t in item.mitre_tactics}
                    ),
                    alert_count=len(candidate_alerts),
                    first_seen_at=min(item.event_timestamp for item in candidate_alerts),
                    last_seen_at=max(item.event_timestamp for item in candidate_alerts),
                    created_at=now,
                    updated_at=now,
                )
            )
            created_incident = True
            for candidate in candidate_alerts:
                await self._incident_repo.link_alert_to_incident(
                    primary_incident.id,
                    candidate.id,
                    correlation_reason,
                )
        else:
            primary_incident = open_incidents[0]
            if len(open_incidents) > 1:
                merged_ids = [inc.id for inc in open_incidents[1:]]
                await self._incident_repo.reassign_and_delete_merged_incidents(
                    merged_ids,
                    primary_incident.id,
                )

            await self._incident_repo.link_alert_to_incident(
                primary_incident.id,
                alert.id,
                correlation_reason,
            )
            for candidate in matched_alerts_by_id.values():
                await self._incident_repo.link_alert_to_incident(
                    primary_incident.id,
                    candidate.id,
                    correlation_reason,
                )

        incident_alerts = await self._incident_repo.get_incident_alerts(primary_incident.id)
        distinct_tools = sorted({item.source_tool for item in incident_alerts})
        distinct_tactics = sorted(
            {tactic for item in incident_alerts for tactic in item.mitre_tactics}
        )
        bonus = compute_correlation_bonus(
            distinct_tools_count=len(distinct_tools),
            distinct_mitre_tactics_count=len(distinct_tactics),
        )

        max_risk = 0
        for member in incident_alerts:
            updated_risk = self._risk_service.recalculate_from_components(
                base_severity_score=member.base_severity_score,
                asset_criticality_score=member.asset_criticality_score,
                correlation_bonus_score=bonus,
                historical_factor_score=member.historical_factor_score,
                spike_detected=member.spike_detected,
            )
            member.correlation_bonus_score = bonus
            member.risk_score = updated_risk
            if updated_risk > max_risk:
                max_risk = updated_risk

        primary_incident.source_tools = distinct_tools
        primary_incident.mitre_tactics = distinct_tactics
        primary_incident.alert_count = len(incident_alerts)
        primary_incident.first_seen_at = min(item.event_timestamp for item in incident_alerts)
        primary_incident.last_seen_at = max(item.event_timestamp for item in incident_alerts)
        primary_incident.risk_score_max = max_risk
        primary_incident.title = _build_incident_title(incident_alerts, distinct_tools)
        primary_incident.updated_at = now
        await self._session.flush()

        if created_incident:
            await self._audit_service.record_event(
                actor_type=AuditActorType.WORKER,
                action="incident.created",
                target_type="incident",
                target_id=str(primary_incident.id),
                details={
                    "source_tools": distinct_tools,
                    "alert_count": len(incident_alerts),
                    "correlation_bonus_score": bonus,
                    "risk_score_max": max_risk,
                    "shared_entities": shared_entities_meta,
                },
                created_at=now,
            )
        if merged_ids:
            await self._audit_service.record_event(
                actor_type=AuditActorType.WORKER,
                action="incident.merged",
                target_type="incident",
                target_id=str(primary_incident.id),
                details={
                    "merged_incident_ids": [str(mid) for mid in merged_ids],
                    "alert_count": len(incident_alerts),
                    "source_tools": distinct_tools,
                    "correlation_bonus_score": bonus,
                },
                created_at=now,
            )

        return CorrelationResult(
            correlated=True,
            incident_id=primary_incident.id,
            created_incident=created_incident,
            merged_incident_ids=tuple(merged_ids),
            linked_alert_count=len(incident_alerts),
            distinct_tools_count=len(distinct_tools),
            correlation_bonus_score=bonus,
            risk_score_max=max_risk,
        )
