"""Healthcheck and readiness business service."""

import asyncio
from datetime import UTC, datetime
from typing import Protocol

from app.core.config import Settings
from app.schemas.health import DependencyStatus, HealthResponse, ReadinessResponse


class DependencyChecker(Protocol):
    """Structural interface for async dependency health probes."""

    async def ping(self, timeout_seconds: float = 3.0) -> bool:
        """Return True if the dependency responds within timeout_seconds."""


class HealthService:
    """Build service liveness and readiness status payloads."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def check(self) -> HealthResponse:
        """Return current liveness information for the API process."""
        return HealthResponse(
            status="ok",
            service=self._settings.app_name,
            version=self._settings.app_version,
            environment=self._settings.app_env,
            timestamp=datetime.now(tz=UTC),
        )

    async def check_readiness(
        self,
        db_checker: DependencyChecker,
        redis_checker: DependencyChecker,
    ) -> tuple[bool, ReadinessResponse]:
        """Probe PostgreSQL and Redis in parallel and return readiness payload."""
        timeout = self._settings.readiness_check_timeout_seconds
        pg_ok, redis_ok = await asyncio.gather(
            db_checker.ping(timeout_seconds=timeout),
            redis_checker.ping(timeout_seconds=timeout),
        )
        all_ready = pg_ok and redis_ok

        payload = ReadinessResponse(
            status="ready" if all_ready else "degraded",
            service=self._settings.app_name,
            version=self._settings.app_version,
            environment=self._settings.app_env,
            timestamp=datetime.now(tz=UTC),
            dependencies=DependencyStatus(
                postgres="ok" if pg_ok else "error",
                redis="ok" if redis_ok else "error",
            ),
            writeback_enabled=self._settings.writeback_enabled,
            notifications_enabled=self._settings.notifications_enabled,
            playbooks_enabled=self._settings.playbooks_enabled,
            playbooks_dry_run=self._settings.playbooks_dry_run,
            containment_enabled=self._settings.containment_enabled,
        )
        return all_ready, payload
