"""Pydantic v2 contracts for SOC KPIs (MTTA, MTTR), breakdowns, and noisy rules."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.enums import AlertSeverity, SourceTool


class SourceMetricsItem(BaseModel):
    """Alert volume and false-positive rate grouped by source tool."""

    model_config = ConfigDict(frozen=True)

    source_tool: SourceTool
    total_alerts: int
    open_alerts: int
    closed_alerts: int
    false_positive_count: int
    false_positive_rate_pct: float


class SeverityMetricsItem(BaseModel):
    """Alert count grouped by normalized severity."""

    model_config = ConfigDict(frozen=True)

    severity: AlertSeverity
    count: int


class AnalystProductivityItem(BaseModel):
    """Triage and closure throughput per SOC analyst."""

    model_config = ConfigDict(frozen=True)

    analyst_id: uuid.UUID | None = None
    username: str
    display_name: str
    claimed_count: int
    closed_count: int
    total_actions: int


class NoisyRuleMetricsItem(BaseModel):
    """Detection rule with high benign/false-positive closure volume."""

    model_config = ConfigDict(frozen=True)

    source_tool: SourceTool
    rule_id: str
    title: str
    total_alerts: int
    noisy_closures: int
    false_positive_rate_pct: float


class SocMetricsResponse(BaseModel):
    """Aggregated SOC executive dashboard payload for GET /api/v1/metrics/soc."""

    model_config = ConfigDict(frozen=True)

    days: int
    generated_at: datetime
    total_alerts: int
    open_alerts: int
    closed_alerts: int
    mtta_minutes: float | None
    mttr_minutes: float | None
    false_positive_rate_pct: float
    auto_closed_count: int
    by_source: list[SourceMetricsItem]
    by_severity: list[SeverityMetricsItem]
    by_analyst: list[AnalystProductivityItem]
    top_noisy_rules: list[NoisyRuleMetricsItem]
