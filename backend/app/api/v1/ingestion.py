"""Ingestion API router for manual and mock synchronization."""

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import (
    INGESTION_ADMIN_ROLES,
    enforce_endpoint_rbac,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.schemas.ingestion import SyncRequest, SyncResponse
from app.services.ingestion_service import IngestionService
from app.workers.tasks_ingestion import poll_connectors_task

logger = structlog.get_logger(__name__)

router = APIRouter(prefix="/ingestion", tags=["ingestion"])


def _has_broker_configured(settings: Settings) -> bool:
    broker = (
        settings.celery_broker_url.get_secret_value().strip()
        if settings.celery_broker_url is not None
        else ""
    )
    redis = (
        settings.redis_url.get_secret_value().strip()
        if settings.redis_url is not None
        else ""
    )
    return bool(broker or redis)


@router.post(
    "/sync",
    response_model=SyncResponse,
    summary="Trigger connector synchronization (sync or async queue)",
)
async def trigger_ingestion_sync(
    payload: SyncRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> SyncResponse:
    """Trigger SIEM/EDR/XDR ingestion synchronously or via Celery worker."""
    if not settings.ingestion_manual_sync_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Manual ingestion sync is disabled by configuration.",
        )

    if payload.mode == "async":
        if not _has_broker_configured(settings):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Celery broker is not configured.",
            )
        if db_manager.is_configured:
            async for session in db_manager.get_session():
                actor = await resolve_actor_for_session(
                    request,
                    session,
                    settings,
                    redis_client=redis_manager.client,
                )
                enforce_endpoint_rbac(actor, settings, INGESTION_ADMIN_ROLES)
                break
        source_values = [s.value for s in payload.sources] if payload.sources else None
        try:
            task = poll_connectors_task.delay(sources=source_values)
        except Exception as exc:
            logger.warning("ingestion_enqueue_failed", error_type=type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Failed to enqueue ingestion task.",
            ) from exc

        response.status_code = status.HTTP_202_ACCEPTED
        return SyncResponse(
            mode="async",
            mock_mode=settings.ingestion_mock_mode,
            task_id=str(task.id),
        )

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
        enforce_endpoint_rbac(actor, settings, INGESTION_ADMIN_ROLES)
        service = IngestionService(
            session=session,
            settings=settings,
            redis_client=redis_manager.client,
        )
        result = await service.sync(sources=payload.sources)
        response.status_code = status.HTTP_200_OK
        return result

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
