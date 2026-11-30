"""Dynamic Risk Score calculation service aligned with HUB SOAR architecture."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from app.models.enums import AlertSeverity, CriticalityTier, QueueType

SEVERITY_BASE_SCORES: dict[AlertSeverity, int] = {
    AlertSeverity.CRITICAL: 55,
    AlertSeverity.HIGH: 40,
    AlertSeverity.MEDIUM: 25,
    AlertSeverity.LOW: 10,
    AlertSeverity.INFO: 5,
}

ASSET_CRITICALITY_SCORES: dict[CriticalityTier, int] = {
    CriticalityTier.TIER_0: 25,
    CriticalityTier.TIER_1: 18,
    CriticalityTier.TIER_2: 12,
    CriticalityTier.TIER_3: 5,
    CriticalityTier.UNKNOWN: 8,
}

PriorityBand = Literal["critical", "high", "medium", "low"]


@dataclass(frozen=True, slots=True)
class RiskScoreInput:
    """Inputs required to compute the dynamic risk score and queue routing."""

    severity: AlertSeverity
    asset_tiers: tuple[CriticalityTier, ...] = (CriticalityTier.UNKNOWN,)
    distinct_tools_count: int = 1
    distinct_mitre_tactics_count: int = 0
    layer1_rule_matched: bool = False
    layer2_benign_match: bool = False
    recurrent_true_positive: bool = False
    spike_detected: bool = False
    enrichment_bonus_score: int = 0


@dataclass(frozen=True, slots=True)
class RiskScoreBreakdown:
    """Detailed score components and resulting routing decision."""

    base_severity_score: int
    asset_criticality_score: int
    correlation_bonus_score: int
    historical_factor_score: int
    risk_score: int
    priority_band: PriorityBand
    queue_type: QueueType
    spike_override_applied: bool
    enrichment_bonus_score: int = 0


def clamp_score(value: int) -> int:
    """Clamp risk score to the official [0, 100] range."""
    return min(100, max(0, value))


def classify_priority_band(risk_score: int) -> PriorityBand:
    """Map numeric risk score (0-100) into SOC priority bands."""
    if risk_score >= 80:
        return "critical"
    if risk_score >= 60:
        return "high"
    if risk_score >= 35:
        return "medium"
    return "low"


def compute_asset_criticality_score(tiers: Iterable[CriticalityTier]) -> int:
    """Select the highest asset criticality score among associated entities."""
    scores = [ASSET_CRITICALITY_SCORES[tier] for tier in tiers]
    return max(scores) if scores else ASSET_CRITICALITY_SCORES[CriticalityTier.UNKNOWN]


def compute_correlation_bonus(
    *,
    distinct_tools_count: int,
    distinct_mitre_tactics_count: int,
) -> int:
    """Compute cross-tool correlation bonus (+10/extra tool, +5 multi-tactic, max +25)."""
    extra_tools = max(0, distinct_tools_count - 1)
    tool_bonus = min(20, extra_tools * 10)
    mitre_bonus = 5 if distinct_mitre_tactics_count >= 2 else 0
    return min(25, tool_bonus + mitre_bonus)


def compute_historical_factor(
    *,
    layer1_rule_matched: bool,
    layer2_benign_match: bool,
    recurrent_true_positive: bool,
    spike_detected: bool,
) -> int:
    """Compute historical factor subtracted in the risk score formula."""
    if spike_detected:
        return 0
    if layer1_rule_matched:
        return 30
    if recurrent_true_positive:
        return -10
    if layer2_benign_match:
        return 15
    return 0


class RiskScoreService:
    """Calculate dynamic risk scores and queue routing for security alerts."""

    def calculate(self, data: RiskScoreInput) -> RiskScoreBreakdown:
        """Evaluate the official Dynamic Risk Score formula and Spike override."""
        base_score = SEVERITY_BASE_SCORES[data.severity]
        asset_score = compute_asset_criticality_score(data.asset_tiers)
        correlation_bonus = compute_correlation_bonus(
            distinct_tools_count=data.distinct_tools_count,
            distinct_mitre_tactics_count=data.distinct_mitre_tactics_count,
        )
        historical_factor = compute_historical_factor(
            layer1_rule_matched=data.layer1_rule_matched,
            layer2_benign_match=data.layer2_benign_match,
            recurrent_true_positive=data.recurrent_true_positive,
            spike_detected=data.spike_detected,
        )

        raw_score = (
            base_score
            + asset_score
            + correlation_bonus
            + max(0, data.enrichment_bonus_score)
            - historical_factor
        )
        final_score = clamp_score(raw_score)
        spike_override_applied = False

        if data.spike_detected:
            final_score = max(final_score, 85)
            queue_type = QueueType.TRIAGE
            spike_override_applied = True
        elif data.layer1_rule_matched:
            queue_type = QueueType.EXPECTED_BASELINE
        else:
            queue_type = QueueType.TRIAGE

        return RiskScoreBreakdown(
            base_severity_score=base_score,
            asset_criticality_score=asset_score,
            correlation_bonus_score=correlation_bonus,
            historical_factor_score=historical_factor,
            risk_score=final_score,
            priority_band=classify_priority_band(final_score),
            queue_type=queue_type,
            spike_override_applied=spike_override_applied,
            enrichment_bonus_score=max(0, data.enrichment_bonus_score),
        )

    def recalculate_from_components(
        self,
        *,
        base_severity_score: int,
        asset_criticality_score: int,
        correlation_bonus_score: int,
        historical_factor_score: int,
        spike_detected: bool,
        enrichment_bonus_score: int = 0,
    ) -> int:
        """Recalculate score from stored alert component columns."""
        effective_history = 0 if spike_detected else historical_factor_score
        score = clamp_score(
            base_severity_score
            + asset_criticality_score
            + correlation_bonus_score
            + max(0, enrichment_bonus_score)
            - effective_history
        )
        if spike_detected:
            return max(score, 85)
        return score
