"""Pydantic v2 contracts for prioritized alerts inbox, details, triage, and write-back."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    CriticalityTier,
    EntityType,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
)


class AlertEntitySummary(BaseModel):
    """Linked entity summary returned inside alert detail responses."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    entity_type: EntityType
    entity_value: str
    criticality_tier: CriticalityTier
    is_correlatable: bool
    role: str


class TriageHistoryItem(BaseModel):
    """Audit entry for a single analyst triage action on an alert."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    alert_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    analyst_id: uuid.UUID
    analyst_username: str | None = None
    action: TriageAction
    classification: TriageClassification | None = None
    justification: str
    previous_queue: QueueType | None = None
    new_queue: QueueType | None = None
    created_at: datetime


class AlertSummaryResponse(BaseModel):
    """Alert summary card item for the prioritized triage inbox."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source_tool: SourceTool
    external_alert_id: str
    rule_id: str | None = None
    title: str
    category: str
    severity: AlertSeverity
    risk_score: int
    queue_type: QueueType
    status: AlertStatus
    spike_detected: bool
    matched_rule_id: uuid.UUID | None = None
    matched_rule_name: str | None = None
    matched_rule_expires_at: datetime | None = None
    matched_rule_ttl_remaining_days: int | None = None
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    event_timestamp: datetime
    ingested_at: datetime
    closed_at: datetime | None = None


class AlertDetailResponse(AlertSummaryResponse):
    """Full alert detail payload including OCSF document, entities, and triage history."""

    fingerprint_hash: str
    description: str | None = None
    base_severity_score: int
    asset_criticality_score: int
    correlation_bonus_score: int
    historical_factor_score: int
    enrichment_bonus_score: int = 0
    enrichment_context: dict[str, object] = Field(default_factory=dict)
    normalized_ocsf: dict[str, object]
    raw_payload: dict[str, object]
    entities: list[AlertEntitySummary] = Field(default_factory=list)
    triage_history: list[TriageHistoryItem] = Field(default_factory=list)


class AlertListResponse(BaseModel):
    """Paginated prioritized alerts inbox response."""

    items: list[AlertSummaryResponse]
    total: int
    limit: int
    offset: int


class TriageRequest(BaseModel):
    """Validated triage workflow action payload."""

    action: TriageAction
    classification: TriageClassification | None = None
    justification: str
    analyst_id: uuid.UUID | None = None
    sync_to_source: bool = False

    @field_validator("justification")
    @classmethod
    def validate_justification(cls, value: str) -> str:
        """Strip whitespace and enforce minimum meaningful justification length."""
        stripped = value.strip()
        if len(stripped) < 15:
            raise ValueError("justification must have at least 15 non-whitespace characters")
        return stripped

    @model_validator(mode="after")
    def validate_classification_for_close(self) -> "TriageRequest":
        """Require explicit classification when closing an alert."""
        if self.action == TriageAction.CLOSE and self.classification is None:
            raise ValueError("classification is required when action is 'close'")
        return self


class CloseAlertRequest(BaseModel):
    """Validated payload for dedicated POST /alerts/{id}/close endpoint."""

    classification: TriageClassification
    justification: str
    analyst_id: uuid.UUID | None = None
    sync_to_source: bool = False

    @field_validator("justification")
    @classmethod
    def validate_justification(cls, value: str) -> str:
        """Strip whitespace and enforce minimum meaningful justification length."""
        stripped = value.strip()
        if len(stripped) < 15:
            raise ValueError("justification must have at least 15 non-whitespace characters")
        return stripped


class ReopenAlertRequest(BaseModel):
    """Validated payload for immediate alert reopening from expected_baseline or closed."""

    justification: str
    analyst_id: uuid.UUID | None = None

    @field_validator("justification")
    @classmethod
    def validate_justification(cls, value: str) -> str:
        """Strip whitespace and enforce minimum meaningful justification length."""
        stripped = value.strip()
        if len(stripped) < 15:
            raise ValueError("justification must have at least 15 non-whitespace characters")
        return stripped


class WritebackResultResponse(BaseModel):
    """Remote source closure result returned without compromising local triage."""

    model_config = ConfigDict(frozen=True)

    status: Literal["success", "failed", "skipped"]
    source_tool: SourceTool
    external_alert_id: str
    http_status: int | None = None
    detail: str = ""


class TriageResponse(BaseModel):
    """Updated alert state alongside the persisted triage history entry."""

    alert: AlertDetailResponse
    triage_entry: TriageHistoryItem
    writeback_result: WritebackResultResponse | None = None


class AlertEnrichmentResponse(BaseModel):
    """Response payload returned after running TI/AD enrichment on an alert."""

    alert: AlertDetailResponse
    risk_score_before: int
    risk_score_after: int
    enrichment_bonus_score: int
    threat_intel_enabled: bool
    ad_enrichment_enabled: bool


class SimilarAlertItem(BaseModel):
    """Historical triaged alert returned by the Layer 2 SOC memory / pgvector endpoint."""

    alert_id: uuid.UUID
    external_alert_id: str
    source_tool: SourceTool
    title: str
    category: str
    severity: AlertSeverity
    risk_score: int
    similarity_score: float
    classification: TriageClassification
    justification: str
    analyst_username: str | None = None
    analyst_display_name: str | None = None
    triaged_at: datetime
    event_timestamp: datetime
    id: uuid.UUID | None = None
    external_id: str | None = None
    resolution: TriageClassification | None = None
    closing_note: str | None = None
    closed_by: str | None = None
    closed_at: datetime | None = None
    match_type: Literal["vector", "heuristic"] = "vector"


class SimilarAlertsResponse(BaseModel):
    """SOC semantic memory response listing similar historically triaged cases."""

    alert_id: uuid.UUID
    model_name: str
    match_type: Literal["vector", "heuristic", "none"] = "vector"
    items: list[SimilarAlertItem] = Field(default_factory=list)
    total: int
    layer2_soft_reduction_eligible: bool
    matching_benign_count: int
