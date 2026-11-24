"""SQLAlchemy repository for entity lookup, updates, and alert risk recalculation."""

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, AlertEntity, Entity
from app.models.enums import AlertStatus, CriticalityTier, EntityType


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class EntityRepository:
    """Data access layer for entities and linked open alerts."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_entities(
        self,
        *,
        entity_type: EntityType | None = None,
        criticality_tier: CriticalityTier | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Entity], int]:
        """Return paginated entities and total matching count."""
        conditions = []
        if entity_type is not None:
            conditions.append(Entity.entity_type == entity_type.value)
        if criticality_tier is not None:
            conditions.append(Entity.criticality_tier == criticality_tier.value)
        if search is not None and search.strip():
            escaped = _escape_like(search.strip())
            conditions.append(Entity.entity_value.ilike(f"%{escaped}%", escape="\\"))

        count_stmt = select(func.count()).select_from(Entity).where(*conditions)
        total = int((await self._session.scalar(count_stmt)) or 0)

        items_stmt = (
            select(Entity)
            .where(*conditions)
            .order_by(Entity.updated_at.desc(), Entity.entity_value.asc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.scalars(items_stmt)).all())
        return items, total

    async def get_by_id(self, entity_id: uuid.UUID) -> Entity | None:
        """Fetch an entity by primary key."""
        return await self._session.get(Entity, entity_id)

    async def update_entity(
        self,
        entity: Entity,
        *,
        criticality_tier: CriticalityTier | None = None,
        is_correlatable: bool | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> Entity:
        """Apply partial updates to an Entity ORM instance."""
        if criticality_tier is not None:
            entity.criticality_tier = criticality_tier.value
        if is_correlatable is not None:
            entity.is_correlatable = is_correlatable
        if extra_metadata is not None:
            entity.extra_metadata = extra_metadata
        await self._session.flush()
        return entity

    async def get_open_alerts_with_tiers(
        self,
        entity_id: uuid.UUID,
    ) -> list[tuple[Alert, list[CriticalityTier]]]:
        """Fetch open/in-progress/reopened alerts linked to entity_id and all their tiers."""
        open_statuses = (
            AlertStatus.OPEN.value,
            AlertStatus.IN_PROGRESS.value,
            AlertStatus.REOPENED.value,
        )
        alerts_stmt = (
            select(Alert)
            .join(AlertEntity, AlertEntity.alert_id == Alert.id)
            .where(
                AlertEntity.entity_id == entity_id,
                Alert.status.in_(open_statuses),
            )
            .distinct()
        )
        alerts = list((await self._session.scalars(alerts_stmt)).all())
        if not alerts:
            return []

        alert_ids = [alert.id for alert in alerts]
        tiers_stmt = (
            select(AlertEntity.alert_id, Entity.criticality_tier)
            .join(Entity, Entity.id == AlertEntity.entity_id)
            .where(AlertEntity.alert_id.in_(alert_ids))
        )
        rows = (await self._session.execute(tiers_stmt)).all()
        tiers_by_alert: dict[uuid.UUID, list[CriticalityTier]] = {}
        for row_alert_id, raw_tier in rows:
            tiers_by_alert.setdefault(row_alert_id, []).append(CriticalityTier(raw_tier))

        return [(alert, tiers_by_alert.get(alert.id, [])) for alert in alerts]
