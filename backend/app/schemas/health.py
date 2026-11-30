"""Healthcheck and readiness response contracts."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    """Liveness response schema for GET /health."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"]
    service: str
    version: str
    environment: str
    timestamp: datetime


class DependencyStatus(BaseModel):
    """Individual dependency readiness state without sensitive details."""

    model_config = ConfigDict(frozen=True)

    postgres: Literal["ok", "error"]
    redis: Literal["ok", "error"]


class ReadinessResponse(BaseModel):
    """Readiness response schema for GET /health/ready and /api/v1/health/ready."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ready", "degraded"]
    service: str
    version: str
    environment: str
    timestamp: datetime
    dependencies: DependencyStatus
    writeback_enabled: bool = False
    notifications_enabled: bool = False
    playbooks_enabled: bool = False
    playbooks_dry_run: bool = True
    containment_enabled: bool = False
