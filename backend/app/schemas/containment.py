"""Pydantic v2 contracts for rapid containment actions (QRadar Block IP & Trend V1 Isolate)."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

from app.models.enums import SourceTool


class BlockIpContainmentRequest(BaseModel):
    """Validated payload to add a public IP to QRadar Reference Set blocklist."""

    ip: str
    reason: str
    confirm: bool

    @field_validator("ip")
    @classmethod
    def validate_ip_non_empty(cls, value: str) -> str:
        """Require a non-empty IP string."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("ip cannot be empty")
        return cleaned

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        """Require explicit justification of at least 5 characters."""
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("reason must have at least 5 non-whitespace characters")
        return cleaned

    @field_validator("confirm")
    @classmethod
    def validate_confirm(cls, value: bool) -> bool:
        """Enforce explicit human/UI double confirmation."""
        if value is not True:
            raise ValueError("confirm must be true to execute containment")
        return value


class IsolateEndpointContainmentRequest(BaseModel):
    """Validated payload to isolate a host/endpoint via Trend Vision One."""

    endpoint: str
    reason: str
    confirm: bool

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint_non_empty(cls, value: str) -> str:
        """Require a non-empty hostname or endpoint GUID."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("endpoint cannot be empty")
        return cleaned

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        """Require explicit justification of at least 5 characters."""
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("reason must have at least 5 non-whitespace characters")
        return cleaned

    @field_validator("confirm")
    @classmethod
    def validate_confirm(cls, value: bool) -> bool:
        """Enforce explicit human/UI double confirmation."""
        if value is not True:
            raise ValueError("confirm must be true to execute containment")
        return value


class ContainmentActionResponse(BaseModel):
    """Audit-backed outcome returned by containment endpoints."""

    model_config = ConfigDict(frozen=True)

    status: Literal["success", "failed", "simulated", "blocked"]
    action: Literal["block_ip", "isolate_endpoint"]
    source_tool: SourceTool
    target: str
    http_status: int | None = None
    detail: str
    simulated: bool
    audited: bool = True
