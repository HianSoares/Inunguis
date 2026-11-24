"""Pydantic v2 contracts for entity criticality management."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import CriticalityTier, EntityType


class EntityResponse(BaseModel):
    """Serialized entity record with criticality tier."""

    model_config = ConfigDict(from_attributes=True, frozen=True)

    id: uuid.UUID
    entity_type: EntityType
    entity_value: str
    criticality_tier: CriticalityTier
    is_correlatable: bool
    extra_metadata: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class EntityListResponse(BaseModel):
    """Paginated response for entity listings."""

    model_config = ConfigDict(frozen=True)

    items: list[EntityResponse]
    total: int
    limit: int
    offset: int


class EntityPatchRequest(BaseModel):
    """Partial update payload for asset criticality and correlation flag."""

    model_config = ConfigDict(frozen=True)

    criticality_tier: CriticalityTier | None = None
    is_correlatable: bool | None = None
    extra_metadata: dict[str, Any] | None = Field(default=None)

    @model_validator(mode="after")
    def _require_at_least_one_field(self) -> "EntityPatchRequest":
        if (
            self.criticality_tier is None
            and self.is_correlatable is None
            and self.extra_metadata is None
        ):
            raise ValueError("At least one field must be provided for update.")
        return self


class EntityPatchResponse(BaseModel):
    """Response returned after updating an entity and recalculating open alerts."""

    model_config = ConfigDict(frozen=True)

    entity: EntityResponse
    recalculated_alerts_count: int
