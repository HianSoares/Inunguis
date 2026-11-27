"""Celery tasks for periodic and on-demand connector ingestion with Redis locking."""

import asyncio
import uuid
from typing import Any

import structlog
from redis.exceptions import RedisError

from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.redis import RedisManager
from app.models.enums import SourceTool
from app.schemas.ingestion import SyncResponse
from app.services.ingestion_service import IngestionService
from app.workers.celery_app import celery_app

logger = structlog.get_logger(__name__)

INGESTION_LOCK_KEY = "inunguis:ingestion:lock"

_RELEASE_LOCK_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
"""


async def _release_distributed_lock(redis_client: Any, lock_token: str) -> None:
    try:
        await redis_client.eval(_RELEASE_LOCK_LUA, 1, INGESTION_LOCK_KEY, lock_token)
    except RedisError as exc:
        logger.warning("ingestion_lock_release_failed", error_type=type(exc).__name__)


async def run_ingestion_cycle(
    *,
    sources: list[SourceTool] | None = None,
    settings: Settings | None = None,
) -> SyncResponse:
    """Execute one asynchronous ingestion cycle protected by a Redis distributed lock."""
    cfg = settings or get_settings()
    db_manager = DatabaseManager(cfg)
    if not db_manager.is_configured:
        raise RuntimeError("DATABASE_URL must be configured to run ingestion worker.")

    redis_manager = RedisManager(cfg)
    redis_client = redis_manager.client
    lock_token = uuid.uuid4().hex
    lock_acquired = False

    try:
        if redis_client is not None:
            lock_ttl = max(
                cfg.ingestion_lock_ttl_seconds,
                cfg.ingestion_poll_interval_seconds * 2,
            )
            try:
                acquired = await redis_client.set(
                    INGESTION_LOCK_KEY,
                    lock_token,
                    nx=True,
                    ex=lock_ttl,
                )
            except RedisError as exc:
                logger.warning("ingestion_lock_acquire_failed", error_type=type(exc).__name__)
                acquired = False
            if not acquired:
                logger.info(
                    "ingestion_cycle_skipped_lock_held",
                    lock_key=INGESTION_LOCK_KEY,
                )
                return SyncResponse(
                    mode="sync",
                    mock_mode=cfg.ingestion_mock_mode,
                    skipped_due_to_lock=True,
                )
            lock_acquired = True

        async for session in db_manager.get_session():
            service = IngestionService(
                session=session,
                settings=cfg,
                redis_client=redis_client,
            )
            return await service.sync(sources=sources)
    finally:
        if lock_acquired and redis_client is not None:
            await _release_distributed_lock(redis_client, lock_token)
        await redis_manager.close()
        await db_manager.dispose()

    raise RuntimeError("Failed to obtain database session for ingestion cycle.")


@celery_app.task(name="hub_soar.ingestion.poll_connectors")
def poll_connectors_task(sources: list[str] | None = None) -> dict[str, Any]:
    """Celery task executing connector polling and returning serialized sync summary."""
    parsed_sources = [SourceTool(item) for item in sources] if sources else None
    result = asyncio.run(run_ingestion_cycle(sources=parsed_sources))
    return result.model_dump(mode="json")
