"""Pydantic v2 schemas for immutable hash-chained audit logs and integrity verification."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.models.enums import AuditActorType


class AuditLogResponse(BaseModel):
    """Single immutable audit trail entry."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sequence_num: int
    actor_id: uuid.UUID | None = None
    actor_type: AuditActorType
    action: str
    target_type: str
    target_id: str
    source_ip: str | None = None
    correlation_id: str | None = None
    details: dict[str, object]
    prev_hash: str
    entry_hash: str
    created_at: datetime

    @field_validator("source_ip", mode="before")
    @classmethod
    def coerce_source_ip(cls, value: object) -> str | None:
        """Convert PostgreSQL INET values (IPv4Address/IPv6Address) to plain strings."""
        if value is None:
            return None
        return str(value)


class AuditLogListResponse(BaseModel):
    """Paginated audit trail listing."""

    items: list[AuditLogResponse]
    total: int
    limit: int
    offset: int


class AuditChainVerificationResponse(BaseModel):
    """Result of full SHA-256 chain integrity verification."""

    is_valid: bool
    checked_count: int
    first_sequence_num: int | None = None
    last_sequence_num: int | None = None
    broken_at_sequence_num: int | None = None
    failure_reason: str | None = None
