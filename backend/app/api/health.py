"""Liveness and readiness endpoint router."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Request, Response, status

from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.redis import RedisManager
from app.schemas.health import HealthResponse, ReadinessResponse
from app.services.health_service import HealthService

router = APIRouter(tags=["health"])


def get_health_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthService:
    """Dependency provider for HealthService."""
    return HealthService(settings=settings)


def get_db_manager(request: Request) -> DatabaseManager:
    """Retrieve DatabaseManager stored on application state."""
    return cast(DatabaseManager, request.app.state.db_manager)


def get_redis_manager(request: Request) -> RedisManager:
    """Retrieve RedisManager stored on application state."""
    return cast(RedisManager, request.app.state.redis_manager)


@router.get("/health", response_model=HealthResponse, summary="Service liveness check")
async def health_check(
    service: Annotated[HealthService, Depends(get_health_service)],
) -> HealthResponse:
    """Return service liveness metadata."""
    return service.check()


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse}},
    summary="Service readiness check (PostgreSQL and Redis)",
)
async def readiness_check(
    response: Response,
    service: Annotated[HealthService, Depends(get_health_service)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> ReadinessResponse:
    """Verify PostgreSQL and Redis connectivity and return 200 or 503."""
    is_ready, payload = await service.check_readiness(
        db_checker=db_manager,
        redis_checker=redis_manager,
    )
    response.status_code = (
        status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    )
    return payload
