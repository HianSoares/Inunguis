"""SQLAlchemy repository for cross-tool correlated incidents and alert linkage."""

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import bindparam, delete, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Alert,
    AlertEntity,
    AlertStatus,
    Entity,
    EntityType,
    Incident,
    IncidentAlert,
    IncidentStatus,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
    TriageHistory,
    User,
)

_CORRELATION_ADVISORY_LOCK_KEY = 734291002


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters so search input is treated literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

PIVOT_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        EntityType.IP.value,
        EntityType.HOSTNAME.value,
        EntityType.USER.value,
        EntityType.HASH_SHA256.value,
        EntityType.HASH_MD5.value,
    }
)


class IncidentRepository:
    """Manage correlated incidents, links, and cross-tool matching queries."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def acquire_correlation_lock(self) -> None:
        """Serialize correlation matching and incident merging inside the transaction."""
        stmt = text("SELECT pg_advisory_xact_lock(:lock_key)").bindparams(
            lock_key=_CORRELATION_ADVISORY_LOCK_KEY
        )
        await self._session.execute(stmt)

    async def get_by_id(self, incident_id: uuid.UUID) -> Incident | None:
        """Fetch an incident by UUID."""
        result = await self._session.execute(select(Incident).where(Incident.id == incident_id))
        return result.scalar_one_or_none()

    async def get_alert_incident_link(self, alert_id: uuid.UUID) -> IncidentAlert | None:
        """Return existing IncidentAlert association for alert_id if already correlated."""
        result = await self._session.execute(
            select(IncidentAlert).where(IncidentAlert.alert_id == alert_id)
        )
        return result.scalar_one_or_none()

    async def get_correlatable_pivot_entities(self, alert_id: uuid.UUID) -> list[Entity]:
        """Return pivot entities linked to alert_id eligible for cross-tool correlation."""
        stmt = (
            select(Entity)
            .join(AlertEntity, AlertEntity.entity_id == Entity.id)
            .where(
                AlertEntity.alert_id == alert_id,
                Entity.is_correlatable.is_(True),
                Entity.entity_type.in_(PIVOT_ENTITY_TYPES),
            )
            .order_by(Entity.entity_type.asc(), Entity.entity_value.asc())
        )
        return list((await self._session.scalars(stmt)).all())

    async def find_matching_triage_alerts_in_window(
        self,
        *,
        alert_id: uuid.UUID,
        entity_ids: Sequence[uuid.UUID],
        window_start: datetime,
        window_end: datetime,
    ) -> list[tuple[Alert, uuid.UUID | None, str, str]]:
        """Find triage alerts sharing pivot entities within the correlation window."""
        unique_entity_ids = list(set(entity_ids))
        if not unique_entity_ids:
            return []

        stmt = (
            select(
                Alert,
                IncidentAlert.incident_id,
                Entity.entity_type,
                Entity.entity_value,
            )
            .join(AlertEntity, AlertEntity.alert_id == Alert.id)
            .join(Entity, Entity.id == AlertEntity.entity_id)
            .outerjoin(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .outerjoin(Incident, Incident.id == IncidentAlert.incident_id)
            .where(
                Alert.id != alert_id,
                Alert.queue_type == QueueType.TRIAGE.value,
                Alert.status != AlertStatus.CLOSED.value,
                Alert.event_timestamp >= window_start,
                Alert.event_timestamp <= window_end,
                AlertEntity.entity_id.in_(unique_entity_ids),
                or_(Incident.id.is_(None), Incident.status != IncidentStatus.CLOSED.value),
            )
            .order_by(Alert.event_timestamp.asc())
        )
        rows = (await self._session.execute(stmt)).all()
        return [(row[0], row[1], row[2], row[3]) for row in rows]

    async def get_incidents_by_ids(self, incident_ids: Sequence[uuid.UUID]) -> list[Incident]:
        """Load open incidents ordered earliest-first for deterministic merge selection."""
        unique_ids = list(set(incident_ids))
        if not unique_ids:
            return []
        stmt = (
            select(Incident)
            .where(
                Incident.id.in_(unique_ids),
                Incident.status != IncidentStatus.CLOSED.value,
            )
            .order_by(Incident.first_seen_at.asc(), Incident.created_at.asc(), Incident.id.asc())
        )
        return list((await self._session.scalars(stmt)).all())

    async def create_incident(self, incident: Incident) -> Incident:
        """Stage and flush a new Incident row."""
        self._session.add(incident)
        await self._session.flush()
        return incident

    async def link_alert_to_incident(
        self,
        incident_id: uuid.UUID,
        alert_id: uuid.UUID,
        correlation_reason: dict[str, Any],
    ) -> None:
        """Associate an alert to an incident idempotently."""
        stmt = (
            pg_insert(IncidentAlert)
            .values(
                incident_id=incident_id,
                alert_id=alert_id,
                correlation_reason=correlation_reason,
            )
            .on_conflict_do_nothing(index_elements=["alert_id"])
        )
        await self._session.execute(stmt)

    async def reassign_and_delete_merged_incidents(
        self,
        source_incident_ids: Sequence[uuid.UUID],
        target_incident_id: uuid.UUID,
    ) -> None:
        """Move all links and triage history into target_incident_id and remove absorbed rows."""
        source_ids = [rid for rid in set(source_incident_ids) if rid != target_incident_id]
        if not source_ids:
            return

        await self._session.execute(
            update(IncidentAlert)
            .where(IncidentAlert.incident_id.in_(source_ids))
            .values(incident_id=target_incident_id)
        )
        await self._session.execute(
            update(TriageHistory)
            .where(TriageHistory.incident_id.in_(source_ids))
            .values(incident_id=target_incident_id)
        )
        await self._session.flush()
        await self._session.execute(delete(Incident).where(Incident.id.in_(source_ids)))
        await self._session.flush()

    async def get_incident_alerts(self, incident_id: uuid.UUID) -> list[Alert]:
        """Return all alerts linked to incident_id ordered chronologically."""
        stmt = (
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
            .order_by(Alert.event_timestamp.asc())
        )
        return list((await self._session.scalars(stmt)).all())

    async def list_incidents(
        self,
        *,
        status: IncidentStatus | None = None,
        source_tool: SourceTool | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Incident], int]:
        """Return paginated incidents sorted by risk_score_max DESC, last_seen_at DESC."""
        conditions = []
        if status is not None:
            conditions.append(Incident.status == status.value)
        if source_tool is not None:
            conditions.append(
                Incident.source_tools.op("@>")(
                    bindparam(
                        "source_tool_filter",
                        value=[source_tool.value],
                        type_=JSONB,
                    )
                )
            )
        if search is not None and search.strip():
            escaped = _escape_like(search.strip())
            conditions.append(Incident.title.ilike(f"%{escaped}%", escape="\\"))

        count_stmt = select(func.count()).select_from(Incident).where(*conditions)
        total = int((await self._session.scalar(count_stmt)) or 0)

        items_stmt = (
            select(Incident)
            .where(*conditions)
            .order_by(Incident.risk_score_max.desc(), Incident.last_seen_at.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.scalars(items_stmt)).all())
        return items, total

    async def get_incident_alerts_with_links(
        self,
        incident_id: uuid.UUID,
    ) -> list[tuple[Alert, IncidentAlert]]:
        """Return alerts alongside their IncidentAlert link rows in timeline order."""
        stmt = (
            select(Alert, IncidentAlert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
            .order_by(Alert.event_timestamp.asc())
        )
        rows = (await self._session.execute(stmt)).all()
        return [(row[0], row[1]) for row in rows]

    async def get_shared_entities_for_incident(
        self,
        incident_id: uuid.UUID,
    ) -> list[tuple[Entity, int]]:
        """Return entities appearing across >= 2 linked alerts in this incident."""
        alert_count_col = func.count(func.distinct(AlertEntity.alert_id))
        stmt = (
            select(Entity, alert_count_col.label("shared_count"))
            .join(AlertEntity, AlertEntity.entity_id == Entity.id)
            .join(IncidentAlert, IncidentAlert.alert_id == AlertEntity.alert_id)
            .where(IncidentAlert.incident_id == incident_id)
            .group_by(Entity.id)
            .having(alert_count_col >= 2)
            .order_by(alert_count_col.desc(), Entity.entity_type.asc(), Entity.entity_value.asc())
        )
        rows = (await self._session.execute(stmt)).all()
        return [(row[0], int(row[1])) for row in rows]

    async def get_incident_triage_history(
        self,
        incident_id: uuid.UUID,
    ) -> list[tuple[TriageHistory, str | None]]:
        """Return triage history entries attached to incident_id newest first."""
        stmt = (
            select(TriageHistory, User.username)
            .outerjoin(User, User.id == TriageHistory.analyst_id)
            .where(TriageHistory.incident_id == incident_id)
            .order_by(TriageHistory.created_at.desc())
        )
        rows = (await self._session.execute(stmt)).all()
        return [(row[0], row[1]) for row in rows]

    async def add_incident_triage_history(
        self,
        *,
        alert_id: uuid.UUID,
        incident_id: uuid.UUID,
        analyst_id: uuid.UUID,
        action: TriageAction,
        classification: TriageClassification | None,
        justification: str,
        previous_queue: QueueType,
        new_queue: QueueType,
        created_at: datetime,
    ) -> TriageHistory:
        """Persist a triage_history entry associating both alert_id and incident_id."""
        entry = TriageHistory(
            alert_id=alert_id,
            incident_id=incident_id,
            analyst_id=analyst_id,
            action=action.value,
            classification=classification.value if classification is not None else None,
            justification=justification,
            previous_queue=previous_queue.value,
            new_queue=new_queue.value,
            created_at=created_at,
        )
        self._session.add(entry)
        await self._session.flush()
        return entry
