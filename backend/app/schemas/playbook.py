"""Pydantic v2 contracts for declarative playbooks, runs history, and dry-run simulations."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AlertSeverity, SourceTool

PlaybookOperator = Literal["eq", "neq", "gte", "lte", "in", "contains"]
PlaybookTrigger = Literal["on_alert_created", "on_incident_created"]
PlaybookActionType = Literal[
    "enrich_alert",
    "notify_soc",
    "add_tag",
    "auto_triage_expected",
    "block_ip_qradar",
    "isolate_host_trend",
]
PlaybookRunStatus = Literal["success", "failed", "simulated", "skipped"]


class PlaybookCondition(BaseModel):
    """Single declarative AND condition evaluated against an alert or its enrichment context."""

    model_config = ConfigDict(frozen=True)

    field: str = Field(min_length=1, max_length=128)
    operator: PlaybookOperator
    value: Any


class PlaybookActionSpec(BaseModel):
    """Action entry declared inside a playbook definition."""

    model_config = ConfigDict(frozen=True)

    type: PlaybookActionType
    params: dict[str, Any] = Field(default_factory=dict)


class PlaybookDefinition(BaseModel):
    """Validated declarative YAML/JSON playbook definition."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    enabled: bool = False
    trigger: PlaybookTrigger = "on_alert_created"
    conditions: list[PlaybookCondition] = Field(default_factory=list)
    actions: list[PlaybookActionSpec] = Field(default_factory=list)
    source_file: str = ""


class PlaybookSummaryResponse(BaseModel):
    """Playbook metadata combined with recent execution counters."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    description: str
    enabled: bool
    trigger: PlaybookTrigger
    conditions: list[PlaybookCondition]
    actions: list[PlaybookActionSpec]
    source_file: str
    total_runs: int = 0
    last_executed_at: datetime | None = None
    last_status: PlaybookRunStatus | None = None


class PlaybookRunResponse(BaseModel):
    """Serialized historical row from playbook_runs."""

    model_config = ConfigDict(frozen=True, from_attributes=True)

    id: uuid.UUID
    playbook_id: str
    playbook_name: str
    alert_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None
    dry_run: bool
    matched: bool
    status: PlaybookRunStatus
    actions_summary: list[dict[str, Any]] = Field(default_factory=list)
    executed_at: datetime
    executed_by: str


class PlaybookListResponse(BaseModel):
    """Response payload for GET /api/v1/playbooks."""

    playbooks_enabled: bool
    playbooks_dry_run: bool
    items: list[PlaybookSummaryResponse]
    recent_runs: list[PlaybookRunResponse] = Field(default_factory=list)


class PlaybookRunListResponse(BaseModel):
    """Paginated response payload for GET /api/v1/playbooks/runs."""

    items: list[PlaybookRunResponse]
    total: int
    limit: int
    offset: int


class SimulatedAlertMatch(BaseModel):
    """Alert matched during a retroactive dry-run simulation."""

    model_config = ConfigDict(frozen=True)

    alert_id: uuid.UUID
    external_alert_id: str
    source_tool: SourceTool
    title: str
    severity: AlertSeverity
    risk_score: int
    event_timestamp: datetime
    planned_actions: list[str]


class PlaybookSimulationResponse(BaseModel):
    """Retroactive dry-run simulation summary returned by POST /playbooks/{id}/simulate."""

    model_config = ConfigDict(frozen=True)

    playbook_id: str
    playbook_name: str
    days: int
    dry_run: Literal[True] = True
    scanned_alerts: int
    matched_count: int
    planned_actions: list[str]
    matched_alerts: list[SimulatedAlertMatch]
