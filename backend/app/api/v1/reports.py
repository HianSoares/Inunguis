"""Reports API router for source tuning analytics and safe CSV/JSON exports."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import (
    GOVERNANCE_ALLOWED_ROLES,
    enforce_endpoint_rbac,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.models.enums import SourceTool
from app.schemas.report import TuningReportResponse
from app.services.tuning_report import TuningReportService

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get(
    "/tuning",
    response_model=None,
    summary="Generate source tuning report in JSON or safe CSV format",
)
async def get_tuning_report(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    source_tool: SourceTool | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    report_format: Annotated[Literal["json", "csv"], Query(alias="format")] = "json",
) -> TuningReportResponse | Response:
    """Aggregate noisy alert rules by origin tool and export JSON or sanitized CSV."""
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
        enforce_endpoint_rbac(actor, settings, GOVERNANCE_ALLOWED_ROLES)
        service = TuningReportService(session)
        report = await service.generate_report(
            days=days,
            source_tool=source_tool,
            limit=limit,
        )
        if report_format == "csv":
            csv_body = service.render_csv(report)
            return Response(
                content=csv_body,
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="hub-soar-tuning-report.csv"',
                    "X-Content-Type-Options": "nosniff",
                },
            )
        return report

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
