"""Pydantic v2 contracts for source tuning reports."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.models.enums import SourceTool

TuningPriority = Literal["high", "medium", "low"]


class TuningRecommendationItem(BaseModel):
    """Per-rule tuning recommendation with noise metrics and source guidance."""

    source_tool: SourceTool
    rule_id: str
    fingerprint_hash: str
    title: str
    category: str
    total_alerts: int
    expected_baseline_count: int
    closed_total: int
    benign_or_fp_count: int
    true_positive_count: int
    noise_rate_percent: float
    estimated_minutes_saved: int
    estimated_hours_saved: float
    priority: TuningPriority
    learned_rule_id: uuid.UUID | None = None
    learned_rule_status: str | None = None
    spike_count: int = 0
    tuning_suggestion: str


class SourceTuningSummary(BaseModel):
    """Aggregated noise and triage savings metrics for a single detection tool."""

    source_tool: SourceTool
    noisy_rules_count: int
    total_alerts: int
    expected_baseline_count: int
    benign_or_fp_count: int
    noise_rate_percent: float
    estimated_minutes_saved: int
    estimated_hours_saved: float


class TuningReportResponse(BaseModel):
    """Complete source tuning report payload returned by /api/v1/reports/tuning."""

    generated_at: datetime
    window_days: int
    minutes_per_alert_estimate: int
    total_noisy_rules: int
    total_noisy_alerts: int
    total_estimated_minutes_saved: int
    total_estimated_hours_saved: float
    by_source: list[SourceTuningSummary] = Field(default_factory=list)
    items: list[TuningRecommendationItem] = Field(default_factory=list)
