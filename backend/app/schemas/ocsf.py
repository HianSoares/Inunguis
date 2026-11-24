"""OCSF-lite Pydantic v2 contracts for normalized security alerts."""

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from app.models.enums import AlertSeverity, EntityType, SourceTool


class NormalizedEntity(BaseModel):
    """Canonical entity extracted from a raw SIEM/EDR/XDR payload."""

    model_config = ConfigDict(frozen=True)

    entity_type: EntityType
    entity_value: str = Field(min_length=1, max_length=512)
    role: str = Field(default="observed", min_length=1, max_length=32)
    is_correlatable: bool = True


class OcsfFindingInfo(BaseModel):
    """OCSF Detection Finding metadata block."""

    model_config = ConfigDict(frozen=True)

    uid: str = Field(min_length=1, max_length=255)
    title: str = Field(min_length=1, max_length=500)
    types: list[str] = Field(default_factory=list)


class OcsfObservable(BaseModel):
    """OCSF observable reference."""

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1, max_length=64)
    type: str = Field(min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=512)


class OcsfNormalizedPayload(BaseModel):
    """Simplified OCSF Detection Finding (class_uid 2004) representation."""

    model_config = ConfigDict(frozen=True)

    class_uid: Literal[2004] = 2004
    class_name: Literal["Detection Finding"] = "Detection Finding"
    activity_name: str = Field(default="Create", min_length=1, max_length=32)
    finding_info: OcsfFindingInfo
    observables: list[OcsfObservable] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedAlertInput(BaseModel):
    """Canonical input contract accepted by AlertRepository for idempotent persistence."""

    model_config = ConfigDict(frozen=True)

    source_tool: SourceTool
    external_alert_id: str = Field(min_length=1, max_length=255)
    rule_id: str = Field(min_length=1, max_length=128)
    fingerprint_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(min_length=1)
    category: str = Field(min_length=1, max_length=120)
    severity: AlertSeverity
    base_severity_score: int = Field(ge=5, le=55)
    asset_criticality_score: int = Field(ge=5, le=25)
    risk_score: int = Field(ge=0, le=100)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    entities: list[NormalizedEntity] = Field(default_factory=list)
    normalized_ocsf: OcsfNormalizedPayload
    raw_payload: dict[str, Any]
    event_timestamp: AwareDatetime

    @field_validator("event_timestamp")
    @classmethod
    def _ensure_utc_timestamp(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class IngestionResult(BaseModel):
    """Result summary returned by idempotent alert ingestion."""

    model_config = ConfigDict(frozen=True)

    alert_id: uuid.UUID
    created: bool
    source_tool: SourceTool
    external_alert_id: str
    entity_count: int
