"""Pydantic v2 contracts for Layer 1 learned rules governance API."""

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import LearnedRuleStatus, RuleClassification, SourceTool

AllowedTtlDays = Literal[30, 60, 90]


class LearnedRuleResponse(BaseModel):
    """Full learned rule governance representation returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    fingerprint_hash: str
    source_tool: SourceTool
    rule_name: str
    pattern_summary: dict[str, object]
    default_classification: RuleClassification
    justification_template: str
    status: LearnedRuleStatus
    ttl_days: int
    activated_at: datetime | None = None
    expires_at: datetime | None = None
    ttl_remaining_days: int | None = None
    baseline_count_per_hour: int
    spike_multiplier: float
    spike_min_absolute: int
    hit_count: int
    spike_count: int
    created_by: uuid.UUID
    created_by_username: str | None = None
    approved_by: uuid.UUID | None = None
    approved_by_username: str | None = None
    created_at: datetime
    updated_at: datetime


class LearnedRuleListResponse(BaseModel):
    """Paginated learned rules response with aggregate status counters."""

    items: list[LearnedRuleResponse]
    total: int
    limit: int
    offset: int
    counts_by_status: dict[str, int] = Field(default_factory=dict)


class ApproveLearnedRuleRequest(BaseModel):
    """Payload for N2/Detection Engineer rule approval with mandatory TTL (30/60/90d)."""

    ttl_days: AllowedTtlDays
    baseline_count_per_hour: int | None = Field(default=None, ge=1, le=100000)
    spike_multiplier: Decimal | None = Field(
        default=None,
        ge=Decimal("1.50"),
        le=Decimal("50.00"),
    )
    spike_min_absolute: int | None = Field(default=None, ge=5, le=100000)
    justification: str | None = Field(default=None, max_length=1000)


class RenewLearnedRuleRequest(BaseModel):
    """Payload to renew TTL on an active or expired learned rule."""

    ttl_days: AllowedTtlDays
    justification: str | None = Field(default=None, max_length=1000)


class UpdateSpikeConfigRequest(BaseModel):
    """Payload to adjust spike breach thresholds on an existing learned rule."""

    baseline_count_per_hour: int = Field(ge=1, le=100000)
    spike_multiplier: Decimal = Field(ge=Decimal("1.50"), le=Decimal("50.00"))
    spike_min_absolute: int = Field(ge=5, le=100000)
    justification: str | None = Field(default=None, max_length=1000)


class RevokeLearnedRuleRequest(BaseModel):
    """Payload to permanently revoke a learned rule with mandatory justification."""

    justification: str

    @field_validator("justification")
    @classmethod
    def validate_justification(cls, value: str) -> str:
        """Ensure meaningful justification for rule revocation."""
        stripped = value.strip()
        if len(stripped) < 10:
            raise ValueError("justification must have at least 10 non-whitespace characters")
        return stripped
