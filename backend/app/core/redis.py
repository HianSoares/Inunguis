"""Async Redis client manager."""

import asyncio
import inspect
from collections.abc import Awaitable
from typing import cast

import structlog
from redis.asyncio import Redis

from app.core.config import Settings

logger = structlog.get_logger(__name__)


class RedisManager:
    """Manage the async Redis connection pool and readiness checks."""

    def __init__(self, settings: Settings) -> None:
        self._client: Redis | None = None

        if settings.redis_url is not None:
            url = settings.redis_url.get_secret_value().strip()
            if url:
                self._client = Redis.from_url(
                    url,
                    decode_responses=True,
                    socket_connect_timeout=settings.readiness_check_timeout_seconds,
                    socket_timeout=settings.readiness_check_timeout_seconds,
                )

    @property
    def is_configured(self) -> bool:
        """Return True when a Redis client is initialized."""
        return self._client is not None

    @property
    def client(self) -> Redis | None:
        """Expose the underlying async Redis client when configured."""
        return self._client

    async def ping(self, timeout_seconds: float = 3.0) -> bool:
        """Ping Redis within timeout_seconds and return health status."""
        client = self._client
        if client is None:
            return False

        async def _probe() -> bool:
            result = client.ping()
            if inspect.isawaitable(result):
                return bool(await cast(Awaitable[bool], result))
            return bool(result)

        try:
            return await asyncio.wait_for(_probe(), timeout=timeout_seconds)
        except Exception as exc:
            logger.warning("redis_readiness_check_failed", error_type=type(exc).__name__)
            return False

    async def close(self) -> None:
        """Close Redis connection pool cleanly."""
        if self._client is not None:
            await self._client.aclose()
