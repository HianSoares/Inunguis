"""Learned Rules Governance API router with RBAC enforcement and SHA-256 audit."""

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
    enforce_roles,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.models.enums import LearnedRuleStatus, SourceTool
from app.schemas.learned_rule import (
    ApproveLearnedRuleRequest,
    LearnedRuleListResponse,
    LearnedRuleResponse,
    RenewLearnedRuleRequest,
    RevokeLearnedRuleRequest,
    UpdateSpikeConfigRequest,
)
from app.services.learned_rule_service import (
    InvalidRuleTransitionError,
    LearnedRuleGovernanceService,
    LearnedRuleNotFoundError,
)
from app.services.learning_layer1 import InvalidLearnedRuleError

router = APIRouter(prefix="/learned-rules", tags=["learned-rules"])


@router.get(
    "",
    response_model=LearnedRuleListResponse,
    summary="List Layer 1 learned rules with status counts",
)
async def list_learned_rules(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    status_filter: Annotated[LearnedRuleStatus | None, Query(alias="status")] = None,
    source_tool: SourceTool | None = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> LearnedRuleListResponse:
    """List learned rules ordered pending-first with optional filters."""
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
        service = LearnedRuleGovernanceService(session)
        return await service.list_rules(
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
    "/{rule_id}",
    response_model=LearnedRuleResponse,
    summary="Get full details of a learned rule",
)
async def get_learned_rule(
    rule_id: uuid.UUID,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> LearnedRuleResponse:
    """Retrieve a single learned rule by UUID."""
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
        service = LearnedRuleGovernanceService(session)
        try:
            return await service.get_rule(rule_id)
        except LearnedRuleNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{rule_id}/approve",
    response_model=LearnedRuleResponse,
    summary="Approve a pending learned rule with mandatory TTL (30/60/90d)",
)
async def approve_learned_rule(
    rule_id: uuid.UUID,
    payload: ApproveLearnedRuleRequest,
    request: Request,
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LearnedRuleResponse:
    """Activate a pending rule (restricted to N2, Detection Engineer, and Admin)."""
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
        enforce_roles(actor, GOVERNANCE_ALLOWED_ROLES)
        service = LearnedRuleGovernanceService(session)
        try:
            return await service.approve_rule(
                rule_id,
                payload,
                actor_id=actor.user_id,
                source_ip=source_ip,
            )
        except LearnedRuleNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidRuleTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        except InvalidLearnedRuleError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{rule_id}/renew",
    response_model=LearnedRuleResponse,
    summary="Renew TTL (30/60/90d) on an active or expired learned rule",
)
async def renew_learned_rule(
    rule_id: uuid.UUID,
    payload: RenewLearnedRuleRequest,
    request: Request,
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LearnedRuleResponse:
    """Extend rule expiration (restricted to N2, Detection Engineer, and Admin)."""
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
        enforce_roles(actor, GOVERNANCE_ALLOWED_ROLES)
        service = LearnedRuleGovernanceService(session)
        try:
            return await service.renew_rule(
                rule_id,
                payload,
                actor_id=actor.user_id,
                source_ip=source_ip,
            )
        except LearnedRuleNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidRuleTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        except InvalidLearnedRuleError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.patch(
    "/{rule_id}/spike-config",
    response_model=LearnedRuleResponse,
    summary="Update baseline and spike breach thresholds for a learned rule",
)
async def update_learned_rule_spike_config(
    rule_id: uuid.UUID,
    payload: UpdateSpikeConfigRequest,
    request: Request,
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LearnedRuleResponse:
    """Tune spike detection thresholds (restricted to N2, Detection Engineer, Admin)."""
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
        enforce_roles(actor, GOVERNANCE_ALLOWED_ROLES)
        service = LearnedRuleGovernanceService(session)
        try:
            return await service.update_spike_config(
                rule_id,
                payload,
                actor_id=actor.user_id,
                source_ip=source_ip,
            )
        except LearnedRuleNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidRuleTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        except InvalidLearnedRuleError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{rule_id}/revoke",
    response_model=LearnedRuleResponse,
    summary="Permanently revoke a learned rule with justification",
)
async def revoke_learned_rule(
    rule_id: uuid.UUID,
    payload: RevokeLearnedRuleRequest,
    request: Request,
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> LearnedRuleResponse:
    """Revoke rule suppression permanently (restricted to N2, Detection Engineer, Admin)."""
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
        enforce_roles(actor, GOVERNANCE_ALLOWED_ROLES)
        service = LearnedRuleGovernanceService(session)
        try:
            return await service.revoke_rule(
                rule_id,
                payload,
                actor_id=actor.user_id,
                source_ip=source_ip,
            )
        except LearnedRuleNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidRuleTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
