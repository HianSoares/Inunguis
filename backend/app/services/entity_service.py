"""Service layer for managing entity criticality and recalculating linked alert risk."""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import CriticalityTier, EntityType
from app.repositories.entity_repo import EntityRepository
from app.schemas.entity import (
    EntityListResponse,
    EntityPatchRequest,
    EntityPatchResponse,
    EntityResponse,
)
from app.services.risk_score import RiskScoreService, compute_asset_criticality_score


class EntityNotFoundError(Exception):
    """Raised when an entity UUID does not exist."""


class EntityService:
    """Coordinate entity queries, criticality updates, and dynamic risk recalculation."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        risk_service: RiskScoreService | None = None,
    ) -> None:
        self._session = session
        self._repo = EntityRepository(session)
        self._risk_service = risk_service or RiskScoreService()

    async def list_entities(
        self,
        *,
        entity_type: EntityType | None = None,
        criticality_tier: CriticalityTier | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> EntityListResponse:
        """List entities matching optional filters."""
        items, total = await self._repo.list_entities(
            entity_type=entity_type,
            criticality_tier=criticality_tier,
            search=search,
            limit=limit,
            offset=offset,
        )
        return EntityListResponse(
            items=[EntityResponse.model_validate(item) for item in items],
            total=total,
            limit=limit,
            offset=offset,
        )

    async def get_entity(self, entity_id: uuid.UUID) -> EntityResponse:
        """Retrieve a single entity by UUID or raise EntityNotFoundError."""
        entity = await self._repo.get_by_id(entity_id)
        if entity is None:
            raise EntityNotFoundError(f"Entity {entity_id} not found.")
        return EntityResponse.model_validate(entity)

    async def patch_entity(
        self,
        entity_id: uuid.UUID,
        payload: EntityPatchRequest,
    ) -> EntityPatchResponse:
        """Update entity properties and recalculate risk scores for open linked alerts."""
        entity = await self._repo.get_by_id(entity_id)
        if entity is None:
            raise EntityNotFoundError(f"Entity {entity_id} not found.")

        previous_tier = entity.criticality_tier
        await self._repo.update_entity(
            entity,
            criticality_tier=payload.criticality_tier,
            is_correlatable=payload.is_correlatable,
            extra_metadata=payload.extra_metadata,
        )

        recalculated_count = 0
        if payload.criticality_tier is not None and payload.criticality_tier.value != previous_tier:
            linked_alerts = await self._repo.get_open_alerts_with_tiers(entity.id)
            for alert, tiers in linked_alerts:
                new_asset_score = compute_asset_criticality_score(tiers)
                new_risk_score = self._risk_service.recalculate_from_components(
                    base_severity_score=alert.base_severity_score,
                    asset_criticality_score=new_asset_score,
                    correlation_bonus_score=alert.correlation_bonus_score,
                    historical_factor_score=alert.historical_factor_score,
                    spike_detected=alert.spike_detected,
                )
                if (
                    alert.asset_criticality_score != new_asset_score
                    or alert.risk_score != new_risk_score
                ):
                    alert.asset_criticality_score = new_asset_score
                    alert.risk_score = new_risk_score
                    recalculated_count += 1

        await self._session.commit()
        await self._session.refresh(entity)

        return EntityPatchResponse(
            entity=EntityResponse.model_validate(entity),
            recalculated_alerts_count=recalculated_count,
        )
