"""Pydantic v2 schemas for correlated multi-tool incidents, timelines, and triage."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    CriticalityTier,
    EntityType,
    IncidentStatus,
    SourceTool,
)
from app.schemas.alert import TriageHistoryItem


class SharedEntitySummary(BaseModel):
    """Correlatable pivot entity shared across multiple alerts in an incident."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    entity_type: EntityType
    entity_value: str
    criticality_tier: CriticalityTier
    is_correlatable: bool
    alert_count: int


class IncidentTimelineAlert(BaseModel):
    """Alert entry ordered chronologically inside a cross-tool incident timeline."""

    id: uuid.UUID
    source_tool: SourceTool
    external_alert_id: str
    title: str
    category: str
    severity: AlertSeverity
    risk_score: int
    status: AlertStatus
    spike_detected: bool
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    event_timestamp: datetime
    linked_at: datetime
    correlation_reason: dict[str, object]


class IncidentSummaryResponse(BaseModel):
    """Correlated incident card returned by GET /api/v1/incidents."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    status: IncidentStatus
    risk_score_max: int
    source_tools: list[SourceTool]
    mitre_tactics: list[str]
    alert_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(IncidentSummaryResponse):
    """Full correlated incident payload with timeline, shared entities, and triage history."""

    shared_entities: list[SharedEntitySummary] = Field(default_factory=list)
    alerts: list[IncidentTimelineAlert] = Field(default_factory=list)
    triage_history: list[TriageHistoryItem] = Field(default_factory=list)


class IncidentListResponse(BaseModel):
    """Paginated correlated incidents response."""

    items: list[IncidentSummaryResponse]
    total: int
    limit: int
    offset: int


class IncidentTriageResponse(BaseModel):
    """Result of applying a triage action across a correlated incident."""

    incident: IncidentDetailResponse
    affected_alerts_count: int
    triage_entries_created: int
