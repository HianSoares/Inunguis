"""Idempotent SQLAlchemy repository for normalized alerts and entities."""

import uuid
from datetime import datetime
from typing import Literal

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Alert,
    AlertEntity,
    AlertSeverity,
    AlertStatus,
    AuthProvider,
    CriticalityTier,
    Entity,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
    TriageHistory,
    User,
    UserRole,
)
from app.schemas.ocsf import IngestionResult, NormalizedAlertInput

_BOOTSTRAP_ANALYST_USERNAME = "soc.bootstrap"
_SYSTEM_RECONCILER_USERNAME = "inunguis.reconciler"

ACTIVE_ALERT_STATUSES: tuple[str, ...] = (
    AlertStatus.OPEN.value,
    AlertStatus.IN_PROGRESS.value,
    AlertStatus.REOPENED.value,
)


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters so user input is treated literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


TIER_SCORES: dict[str, int] = {
    CriticalityTier.TIER_0.value: 25,
    CriticalityTier.TIER_1.value: 18,
    CriticalityTier.TIER_2.value: 12,
    CriticalityTier.TIER_3.value: 5,
    CriticalityTier.UNKNOWN.value: 8,
}


class AlertRepository:
    """Persist normalized alerts and extracted entities idempotently."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def ingest_alert(self, payload: NormalizedAlertInput) -> IngestionResult:
        """Insert an alert and link entities atomically, skipping duplicates."""
        alert_stmt = (
            pg_insert(Alert)
            .values(
                source_tool=payload.source_tool.value,
                external_alert_id=payload.external_alert_id,
                rule_id=payload.rule_id,
                fingerprint_hash=payload.fingerprint_hash,
                title=payload.title,
                description=payload.description,
                category=payload.category,
                severity=payload.severity.value,
                base_severity_score=payload.base_severity_score,
                asset_criticality_score=payload.asset_criticality_score,
                correlation_bonus_score=0,
                historical_factor_score=0,
                risk_score=payload.risk_score,
                mitre_tactics=payload.mitre_tactics,
                mitre_techniques=payload.mitre_techniques,
                normalized_ocsf=payload.normalized_ocsf.model_dump(mode="json"),
                raw_payload=payload.raw_payload,
                event_timestamp=payload.event_timestamp,
            )
            .on_conflict_do_nothing(index_elements=["source_tool", "external_alert_id"])
            .returning(Alert.id)
        )
        inserted_id = (await self._session.execute(alert_stmt)).scalar_one_or_none()

        if inserted_id is None:
            existing_stmt = select(Alert.id).where(
                Alert.source_tool == payload.source_tool.value,
                Alert.external_alert_id == payload.external_alert_id,
            )
            existing_id = (await self._session.execute(existing_stmt)).scalar_one()
            return IngestionResult(
                alert_id=existing_id,
                created=False,
                source_tool=payload.source_tool,
                external_alert_id=payload.external_alert_id,
                entity_count=0,
            )

        max_asset_score = payload.asset_criticality_score
        linked_count = 0

        for entity in payload.entities:
            entity_stmt = (
                pg_insert(Entity)
                .values(
                    entity_type=entity.entity_type.value,
                    entity_value=entity.entity_value,
                    is_correlatable=entity.is_correlatable,
                )
                .on_conflict_do_update(
                    index_elements=["entity_type", "entity_value"],
                    set_={"updated_at": func.now()},
                )
                .returning(Entity.id, Entity.criticality_tier)
            )
            row = (await self._session.execute(entity_stmt)).one()
            entity_id: uuid.UUID = row.id
            tier_score = TIER_SCORES.get(row.criticality_tier, 8)
            if tier_score > max_asset_score:
                max_asset_score = tier_score

            link_stmt = (
                pg_insert(AlertEntity)
                .values(
                    alert_id=inserted_id,
                    entity_id=entity_id,
                    role=entity.role,
                )
                .on_conflict_do_nothing(index_elements=["alert_id", "entity_id", "role"])
            )
            await self._session.execute(link_stmt)
            linked_count += 1

        if max_asset_score != payload.asset_criticality_score:
            updated_risk = min(100, max(0, payload.base_severity_score + max_asset_score))
            await self._session.execute(
                update(Alert)
                .where(Alert.id == inserted_id)
                .values(
                    asset_criticality_score=max_asset_score,
                    risk_score=updated_risk,
                )
            )

        return IngestionResult(
            alert_id=inserted_id,
            created=True,
            source_tool=payload.source_tool,
            external_alert_id=payload.external_alert_id,
            entity_count=linked_count,
        )

    async def list_alerts(
        self,
        *,
        queue_type: QueueType | None = None,
        severity: AlertSeverity | None = None,
        source_tool: SourceTool | None = None,
        status: AlertStatus | Literal["active"] | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Alert], int]:
        """Return paginated alerts ordered by risk_score DESC, event_timestamp DESC."""
        conditions = []
        if queue_type is not None:
            conditions.append(Alert.queue_type == queue_type.value)
        if severity is not None:
            conditions.append(Alert.severity == severity.value)
        if source_tool is not None:
            conditions.append(Alert.source_tool == source_tool.value)
        if status == "active":
            conditions.append(Alert.status.in_(ACTIVE_ALERT_STATUSES))
        elif isinstance(status, AlertStatus):
            conditions.append(Alert.status == status.value)
        if search is not None and search.strip():
            escaped = _escape_like(search.strip())
            pattern = f"%{escaped}%"
            conditions.append(
                or_(
                    Alert.title.ilike(pattern, escape="\\"),
                    Alert.external_alert_id.ilike(pattern, escape="\\"),
                    Alert.category.ilike(pattern, escape="\\"),
                )
            )

        count_stmt = select(func.count()).select_from(Alert).where(*conditions)
        total = int((await self._session.scalar(count_stmt)) or 0)

        items_stmt = (
            select(Alert)
            .where(*conditions)
            .order_by(Alert.risk_score.desc(), Alert.event_timestamp.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.scalars(items_stmt)).all())
        return items, total

    async def list_active_alerts_for_source(self, source_tool: SourceTool) -> list[Alert]:
        """Return all open, in_progress, or reopened alerts belonging to a source tool."""
        stmt = select(Alert).where(
            Alert.source_tool == source_tool.value,
            Alert.status.in_(ACTIVE_ALERT_STATUSES),
        )
        return list((await self._session.scalars(stmt)).all())

    async def get_by_id(self, alert_id: uuid.UUID) -> Alert | None:
        """Fetch an alert ORM row by primary key UUID."""
        result = await self._session.execute(select(Alert).where(Alert.id == alert_id))
        return result.scalar_one_or_none()

    async def get_entities_for_alert(self, alert_id: uuid.UUID) -> list[tuple[Entity, str]]:
        """Fetch all linked Entity rows alongside their alert_entities.role."""
        result = await self._session.execute(
            select(Entity, AlertEntity.role)
            .join(AlertEntity, AlertEntity.entity_id == Entity.id)
            .where(AlertEntity.alert_id == alert_id)
            .order_by(Entity.entity_type.asc(), Entity.entity_value.asc())
        )
        return [(row[0], row[1]) for row in result.all()]

    async def get_triage_history(
        self, alert_id: uuid.UUID
    ) -> list[tuple[TriageHistory, str | None]]:
        """Fetch triage history entries ordered newest first with analyst username."""
        result = await self._session.execute(
            select(TriageHistory, User.username)
            .outerjoin(User, User.id == TriageHistory.analyst_id)
            .where(TriageHistory.alert_id == alert_id)
            .order_by(TriageHistory.created_at.desc())
        )
        return [(row[0], row[1]) for row in result.all()]

    async def get_user_by_id(self, user_id: uuid.UUID) -> User | None:
        """Fetch a user row by primary key UUID."""
        result = await self._session.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    async def get_or_create_bootstrap_analyst(self) -> User:
        """Resolve or idempotently create the bootstrap SOC analyst."""
        stmt = (
            pg_insert(User)
            .values(
                username=_BOOTSTRAP_ANALYST_USERNAME,
                email="soc.bootstrap@hubsoar.local",
                display_name="Bootstrap SOC Analyst",
                role=UserRole.SOC_ANALYST_N1.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="bootstrap-soc-analyst",
                is_active=True,
            )
            .on_conflict_do_nothing(index_elements=["username"])
        )
        await self._session.execute(stmt)
        result = await self._session.execute(
            select(User).where(User.username == _BOOTSTRAP_ANALYST_USERNAME)
        )
        return result.scalar_one()

    async def get_or_create_system_reconciler(self) -> User:
        """Resolve or idempotently create the system user for remote reconciliation closures."""
        stmt = (
            pg_insert(User)
            .values(
                username=_SYSTEM_RECONCILER_USERNAME,
                email="inunguis.reconciler@inunguis.local",
                display_name="Inunguis Auto-Reconciler",
                role=UserRole.ADMIN.value,
                auth_provider=AuthProvider.OIDC.value,
                external_subject="inunguis-system-reconciler",
                is_active=True,
            )
            .on_conflict_do_nothing(index_elements=["username"])
        )
        await self._session.execute(stmt)
        result = await self._session.execute(
            select(User).where(User.username == _SYSTEM_RECONCILER_USERNAME)
        )
        return result.scalar_one()

    async def add_triage_history(
        self,
        *,
        alert_id: uuid.UUID,
        analyst_id: uuid.UUID,
        action: TriageAction,
        classification: TriageClassification | None,
        justification: str,
        previous_queue: QueueType,
        new_queue: QueueType,
        created_at: datetime | None = None,
    ) -> TriageHistory:
        """Insert a new triage_history audit row and flush to obtain its generated ID."""
        entry = TriageHistory(
            alert_id=alert_id,
            analyst_id=analyst_id,
            action=action.value,
            classification=classification.value if classification is not None else None,
            justification=justification,
            previous_queue=previous_queue.value,
            new_queue=new_queue.value,
        )
        if created_at is not None:
            entry.created_at = created_at
        self._session.add(entry)
        await self._session.flush()
        return entry
