"""Reports API router for source tuning analytics and safe CSV/JSON exports."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from app.api.health import get_db_manager
from app.core.database import DatabaseManager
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
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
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
