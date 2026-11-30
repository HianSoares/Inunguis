"""Admin endpoint for testing outbound Microsoft Teams and Telegram notifications."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import enforce_endpoint_rbac, resolve_actor_for_session
from app.core.redis import RedisManager
from app.models.enums import UserRole
from app.services.notification_service import NotificationService

router = APIRouter(prefix="/notifications", tags=["notifications"])

ADMIN_ONLY_ROLES: frozenset[UserRole] = frozenset({UserRole.ADMIN})


class NotificationChannelResult(BaseModel):
    """Delivery outcome per notification channel."""

    model_config = ConfigDict(frozen=True)

    channel: Literal["teams", "telegram"]
    status: Literal["sent", "failed", "skipped"]
    detail: str


class NotificationTestResponse(BaseModel):
    """Response payload for POST /api/v1/notifications/test."""

    model_config = ConfigDict(frozen=True)

    notifications_enabled: bool
    channels: list[NotificationChannelResult]


@router.post(
    "/test",
    response_model=NotificationTestResponse,
    summary="Send a test notification to configured Teams/Telegram channels (admin only)",
)
async def test_notifications(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> NotificationTestResponse:
    """Trigger immediate test delivery to Teams and Telegram for admin verification."""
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
        enforce_endpoint_rbac(actor, settings, ADMIN_ONLY_ROLES, strict_always=True)

        service = NotificationService(
            settings=settings,
            redis_client=redis_manager.client,
        )
        outcomes = await service.send_test_notification(requested_by=actor.username)
        return NotificationTestResponse(
            notifications_enabled=settings.notifications_enabled,
            channels=[
                NotificationChannelResult(
                    channel=item.channel,
                    status=item.status,
                    detail=item.detail,
                )
                for item in outcomes
            ],
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
