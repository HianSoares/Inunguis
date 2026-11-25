"""Celery periodic maintenance tasks for Layer 1 TTL expiration."""

import asyncio
from datetime import datetime
from typing import Any

import structlog

from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.services.learning_layer1 import Layer1LearningService
from app.workers.celery_app import celery_app

logger = structlog.get_logger(__name__)


async def run_expire_learned_rules_cycle(
    *,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Expire overdue active learned rules and record audit entries atomically."""
    cfg = settings or get_settings()
    db_manager = DatabaseManager(cfg)
    if not db_manager.is_configured:
        raise RuntimeError("DATABASE_URL must be configured to run TTL maintenance worker.")

    try:
        async for session in db_manager.get_session():
            service = Layer1LearningService(session)
            summary = await service.expire_due_rules(now=now)
            await session.commit()
            logger.info(
                "learned_rules_ttl_expiration_completed",
                expired_count=summary.expired_count,
            )
            return {
                "expired_count": summary.expired_count,
                "expired_rule_ids": [str(rid) for rid in summary.expired_rule_ids],
                "checked_at": summary.checked_at.isoformat(),
            }
    finally:
        await db_manager.dispose()

    raise RuntimeError("Failed to obtain database session for TTL maintenance cycle.")


@celery_app.task(name="hub_soar.maintenance.expire_learned_rules")
def expire_learned_rules_task() -> dict[str, Any]:
    """Celery task transitioning overdue active Layer 1 rules to expired."""
    return asyncio.run(run_expire_learned_rules_cycle())
