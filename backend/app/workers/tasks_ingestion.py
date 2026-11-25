"""Celery tasks for periodic and on-demand connector ingestion."""

import asyncio
from typing import Any

from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.redis import RedisManager
from app.models.enums import SourceTool
from app.schemas.ingestion import SyncResponse
from app.services.ingestion_service import IngestionService
from app.workers.celery_app import celery_app


async def run_ingestion_cycle(
    *,
    sources: list[SourceTool] | None = None,
    settings: Settings | None = None,
) -> SyncResponse:
    """Execute one asynchronous ingestion cycle with a dedicated database manager."""
    cfg = settings or get_settings()
    db_manager = DatabaseManager(cfg)
    if not db_manager.is_configured:
        raise RuntimeError("DATABASE_URL must be configured to run ingestion worker.")

    redis_manager = RedisManager(cfg)
    try:
        async for session in db_manager.get_session():
            service = IngestionService(
                session=session,
                settings=cfg,
                redis_client=redis_manager.client,
            )
            return await service.sync(sources=sources)
    finally:
        await redis_manager.close()
        await db_manager.dispose()

    raise RuntimeError("Failed to obtain database session for ingestion cycle.")


@celery_app.task(name="hub_soar.ingestion.poll_connectors")
def poll_connectors_task(sources: list[str] | None = None) -> dict[str, Any]:
    """Celery task executing connector polling and returning serialized sync summary."""
    parsed_sources = [SourceTool(item) for item in sources] if sources else None
    result = asyncio.run(run_ingestion_cycle(sources=parsed_sources))
    return result.model_dump(mode="json")
