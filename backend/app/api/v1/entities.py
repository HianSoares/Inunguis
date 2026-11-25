"""Entities API router for listing and managing asset criticality."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import (
    ALL_SOC_ROLES,
    GOVERNANCE_ALLOWED_ROLES,
    enforce_endpoint_rbac,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.models.enums import CriticalityTier, EntityType
from app.schemas.entity import (
    EntityListResponse,
    EntityPatchRequest,
    EntityPatchResponse,
    EntityResponse,
)
from app.services.entity_service import EntityNotFoundError, EntityService

router = APIRouter(prefix="/entities", tags=["entities"])


@router.get("", response_model=EntityListResponse, summary="List normalized entities")
async def list_entities(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    entity_type: EntityType | None = None,
    criticality_tier: CriticalityTier | None = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EntityListResponse:
    """List entities with optional filtering by type, tier, and substring search."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        enforce_endpoint_rbac(actor, settings, ALL_SOC_ROLES)
        service = EntityService(session)
        return await service.list_entities(
            entity_type=entity_type,
            criticality_tier=criticality_tier,
            search=search,
            limit=limit,
            offset=offset,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get("/{entity_id}", response_model=EntityResponse, summary="Get entity by UUID")
async def get_entity(
    entity_id: uuid.UUID,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> EntityResponse:
    """Retrieve a single entity record."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        enforce_endpoint_rbac(actor, settings, ALL_SOC_ROLES)
        service = EntityService(session)
        try:
            return await service.get_entity(entity_id)
        except EntityNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Entity not found.",
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.patch(
    "/{entity_id}",
    response_model=EntityPatchResponse,
    summary="Update entity criticality tier and recalculate linked alert scores",
)
async def patch_entity(
    entity_id: uuid.UUID,
    payload: EntityPatchRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> EntityPatchResponse:
    """Update entity criticality/correlatable flag and refresh linked open alert scores."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    source_ip = request.client.host if request.client is not None else None
    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        enforce_endpoint_rbac(actor, settings, GOVERNANCE_ALLOWED_ROLES)
        service = EntityService(session)
        try:
            return await service.patch_entity(entity_id, payload, source_ip=source_ip)
        except EntityNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Entity not found.",
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
