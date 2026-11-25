"""Correlated incidents API router for multi-tool timelines and incident triage."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import (
    ALL_SOC_ROLES,
    enforce_endpoint_rbac,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.models.enums import IncidentStatus, SourceTool
from app.schemas.alert import TriageRequest
from app.schemas.incident import (
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentTriageResponse,
)
from app.services.incident_service import (
    IncidentNotFoundError,
    IncidentService,
    InvalidIncidentTransitionError,
)
from app.services.triage_service import AnalystNotFoundError

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=IncidentListResponse, summary="List correlated incidents")
async def list_incidents(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    status_filter: Annotated[IncidentStatus | None, Query(alias="status")] = None,
    source_tool: SourceTool | None = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> IncidentListResponse:
    """Return paginated correlated incidents ordered by risk_score_max DESC."""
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
        service = IncidentService(session)
        return await service.list_incidents(
            status=status_filter,
            source_tool=source_tool,
            search=search,
            limit=limit,
            offset=offset,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/{incident_id}",
    response_model=IncidentDetailResponse,
    summary="Get correlated incident details and multi-tool timeline",
)
async def get_incident_detail(
    incident_id: uuid.UUID,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> IncidentDetailResponse:
    """Retrieve incident timeline, shared entities, MITRE tactics, and triage history."""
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
        service = IncidentService(session)
        try:
            return await service.get_incident_detail(incident_id)
        except IncidentNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{incident_id}/triage",
    response_model=IncidentTriageResponse,
    summary="Execute analyst triage action on a correlated incident",
)
async def triage_incident(
    incident_id: uuid.UUID,
    payload: TriageRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> IncidentTriageResponse:
    """Propagate claim, close, reopen, or escalate workflow across linked alerts."""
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
        enforce_endpoint_rbac(actor, settings, ALL_SOC_ROLES)
        effective_payload = (
            payload.model_copy(update={"analyst_id": actor.user_id})
            if payload.analyst_id is None and actor.is_jwt_authenticated
            else payload
        )
        service = IncidentService(session)
        try:
            return await service.triage_incident(
                incident_id,
                effective_payload,
                source_ip=source_ip,
            )
        except (IncidentNotFoundError, AnalystNotFoundError) as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidIncidentTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
