"""API router for SOC operational metrics (MTTA, MTTR, FP rate, analyst throughput)."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import ALL_SOC_ROLES, enforce_endpoint_rbac, resolve_actor_for_session
from app.core.redis import RedisManager
from app.schemas.metrics import SocMetricsResponse
from app.services.soc_metrics_service import SocMetricsService

router = APIRouter(prefix="/metrics", tags=["metrics"])


@router.get(
    "/soc",
    response_model=SocMetricsResponse,
    summary="Compute SOC MTTA, MTTR, volume breakdown, and noisy rules",
)
async def get_soc_metrics(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> SocMetricsResponse:
    """Return SOC operational KPIs calculated over the requested lookback window."""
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
        return await SocMetricsService(session).get_soc_metrics(days=days)

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
