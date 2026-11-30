"""Alerts API router for prioritized triage inbox, expected queue, details, and workflow."""

import uuid
from typing import Annotated, Literal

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
from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    QueueType,
    SourceTool,
    TriageAction,
)
from app.schemas.alert import (
    AlertDetailResponse,
    AlertEnrichmentResponse,
    AlertListResponse,
    CloseAlertRequest,
    ReopenAlertRequest,
    SimilarAlertsResponse,
    TriageRequest,
    TriageResponse,
)
from app.services.enrichment_service import AlertEnrichmentService
from app.services.similarity_service import (
    SimilarityAlertNotFoundError,
    SimilarityService,
)
from app.services.triage_service import (
    AlertNotFoundError,
    AnalystNotFoundError,
    InvalidTriageTransitionError,
    TriageService,
)

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=AlertListResponse, summary="List prioritized alerts inbox")
async def list_alerts(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    queue_type: QueueType | None = None,
    severity: AlertSeverity | None = None,
    source_tool: SourceTool | None = None,
    status_filter: Annotated[AlertStatus | Literal["active"] | None, Query(alias="status")] = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertListResponse:
    """Return paginated alerts sorted by risk_score DESC, then event_timestamp DESC."""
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
        service = TriageService(session)
        return await service.list_alerts(
            queue_type=queue_type,
            severity=severity,
            source_tool=source_tool,
            status=status_filter,
            search=search,
            limit=limit,
            offset=offset,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/expected",
    response_model=AlertListResponse,
    summary="List alerts routed to the expected_baseline queue with TTL metadata",
)
async def list_expected_baseline_alerts(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    severity: AlertSeverity | None = None,
    source_tool: SourceTool | None = None,
    status_filter: Annotated[AlertStatus | Literal["active"] | None, Query(alias="status")] = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertListResponse:
    """Return paginated expected_baseline alerts sorted by risk_score DESC."""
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
        service = TriageService(session)
        return await service.list_alerts(
            queue_type=QueueType.EXPECTED_BASELINE,
            severity=severity,
            source_tool=source_tool,
            status=status_filter,
            search=search,
            limit=limit,
            offset=offset,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get("/{alert_id}", response_model=AlertDetailResponse, summary="Get alert full details")
async def get_alert_detail(
    alert_id: uuid.UUID,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> AlertDetailResponse:
    """Retrieve complete alert details including normalized OCSF, entities, and history."""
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
        service = TriageService(session)
        try:
            return await service.get_alert_detail(alert_id)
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
    "/{alert_id}/triage",
    response_model=TriageResponse,
    summary="Execute analyst triage action on an alert",
)
async def triage_alert(
    alert_id: uuid.UUID,
    payload: TriageRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> TriageResponse:
    """Apply claim, close, reopen, or escalate workflow transition with audit trail."""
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
        service = TriageService(session, settings=settings)
        try:
            return await service.triage_alert(
                alert_id,
                effective_payload,
                source_ip=source_ip,
            )
        except (AlertNotFoundError, AnalystNotFoundError) as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidTriageTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{alert_id}/close",
    response_model=TriageResponse,
    summary="Close an alert locally with optional fail-safe upstream write-back",
)
async def close_alert(
    alert_id: uuid.UUID,
    payload: CloseAlertRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> TriageResponse:
    """Close an alert locally and optionally mirror closure to QRadar / Trend Vision One."""
    triage_payload = TriageRequest(
        action=TriageAction.CLOSE,
        classification=payload.classification,
        justification=payload.justification,
        analyst_id=payload.analyst_id,
        sync_to_source=payload.sync_to_source,
    )
    return await triage_alert(
        alert_id=alert_id,
        payload=triage_payload,
        request=request,
        settings=settings,
        db_manager=db_manager,
        redis_manager=redis_manager,
    )


@router.post(
    "/{alert_id}/reopen",
    response_model=TriageResponse,
    summary="Reopen an expected_baseline or closed alert into the active triage queue",
)
async def reopen_alert(
    alert_id: uuid.UUID,
    payload: ReopenAlertRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> TriageResponse:
    """Move alert back to triage queue, clear Layer 1 suppression, and audit action."""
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
        service = TriageService(session, settings=settings)
        try:
            return await service.reopen_alert(
                alert_id,
                effective_payload,
                source_ip=source_ip,
            )
        except (AlertNotFoundError, AnalystNotFoundError) as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc
        except InvalidTriageTransitionError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{alert_id}/enrich",
    response_model=AlertEnrichmentResponse,
    summary="Enrich alert IOCs via Threat Intel and AD context (on-demand)",
)
async def enrich_alert(
    alert_id: uuid.UUID,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> AlertEnrichmentResponse:
    """Run Threat Intelligence and read-only AD enrichment with Redis caching."""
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
        enrichment_service = AlertEnrichmentService(
            session,
            settings,
            redis_client=redis_manager.client,
        )
        triage_service = TriageService(session, settings=settings)
        try:
            outcome = await enrichment_service.enrich_alert(
                alert_id,
                actor_id=actor.user_id,
                source_ip=source_ip,
                commit=True,
            )
            detail = await triage_service.get_alert_detail(alert_id)
        except AlertNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

        return AlertEnrichmentResponse(
            alert=detail,
            risk_score_before=outcome.risk_score_before,
            risk_score_after=outcome.risk_score_after,
            enrichment_bonus_score=outcome.enrichment_bonus_score,
            threat_intel_enabled=settings.threat_intel_enabled,
            ad_enrichment_enabled=settings.ad_enrichment_enabled,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/{alert_id}/similar",
    response_model=SimilarAlertsResponse,
    summary="List historically closed similar alerts (pgvector + heuristic fallback)",
)
async def get_similar_alerts(
    alert_id: uuid.UUID,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    limit: Annotated[int, Query(ge=1, le=20)] = 5,
    min_similarity: Annotated[float, Query(ge=0.0, le=1.0)] = 0.5,
) -> SimilarAlertsResponse:
    """Query Top-K closed alerts by pgvector cosine similarity with heuristic fallback."""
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
        service = SimilarityService(
            session,
            similarity_threshold=settings.layer2_similarity_threshold,
            min_similar_cases=settings.layer2_min_similar_cases,
        )
        try:
            return await service.get_similar_alerts(
                alert_id,
                limit=limit,
                min_similarity=min_similarity,
            )
        except SimilarityAlertNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
