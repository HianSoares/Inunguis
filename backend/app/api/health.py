"""Liveness endpoint router."""

from typing import Annotated

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse
from app.services.health_service import HealthService

router = APIRouter(tags=["health"])


def get_health_service(
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthService:
    """Dependency provider for HealthService."""
    return HealthService(settings=settings)


@router.get("/health", response_model=HealthResponse, summary="Service liveness check")
async def health_check(
    service: Annotated[HealthService, Depends(get_health_service)],
) -> HealthResponse:
    """Return service liveness metadata."""
    return service.check()
