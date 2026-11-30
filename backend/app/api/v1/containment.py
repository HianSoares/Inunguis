"""API router for rapid containment actions (QRadar Reference Set & Trend V1 Isolation)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import (
    GOVERNANCE_ALLOWED_ROLES,
    enforce_endpoint_rbac,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.schemas.containment import (
    BlockIpContainmentRequest,
    ContainmentActionResponse,
    IsolateEndpointContainmentRequest,
)
from app.services.containment_service import ContainmentService
from app.services.triage_service import AlertNotFoundError

router = APIRouter(prefix="/alerts", tags=["containment"])


@router.post(
    "/{alert_id}/contain/block-ip",
    response_model=ContainmentActionResponse,
    summary="Block a public IP in QRadar Reference Set (N2 / DetEng / Admin)",
)
async def contain_block_ip(
    alert_id: uuid.UUID,
    payload: BlockIpContainmentRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> ContainmentActionResponse:
    """Validate public IP (anti-auto-DoS), enforce confirmation, execute or simulate, and audit."""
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
        enforce_endpoint_rbac(
            actor,
            settings,
            GOVERNANCE_ALLOWED_ROLES,
            strict_always=True,
        )
        service = ContainmentService(session, settings)
        try:
            return await service.block_ip(
                alert_id,
                ip=payload.ip,
                reason=payload.reason,
                actor_id=actor.user_id,
                actor_username=actor.username,
                source_ip=source_ip,
            )
        except AlertNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{alert_id}/contain/isolate-endpoint",
    response_model=ContainmentActionResponse,
    summary="Isolate an endpoint in Trend Vision One (N2 / DetEng / Admin)",
)
async def contain_isolate_endpoint(
    alert_id: uuid.UUID,
    payload: IsolateEndpointContainmentRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> ContainmentActionResponse:
    """Enforce confirmation & RBAC, isolate endpoint via Trend V1 or simulate, and audit."""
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
        enforce_endpoint_rbac(
            actor,
            settings,
            GOVERNANCE_ALLOWED_ROLES,
            strict_always=True,
        )
        service = ContainmentService(session, settings)
        try:
            return await service.isolate_endpoint(
                alert_id,
                endpoint=payload.endpoint,
                reason=payload.reason,
                actor_id=actor.user_id,
                actor_username=actor.username,
                source_ip=source_ip,
            )
        except AlertNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
