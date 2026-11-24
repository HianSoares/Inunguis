"""Exhaustive unit tests for the Dynamic Risk Score formula and Spike override."""

import pytest

from app.models.enums import AlertSeverity, CriticalityTier, QueueType
from app.services.risk_score import (
    ASSET_CRITICALITY_SCORES,
    SEVERITY_BASE_SCORES,
    RiskScoreInput,
    RiskScoreService,
    classify_priority_band,
)


@pytest.mark.parametrize(
    ("severity", "expected_base"),
    [
        (AlertSeverity.CRITICAL, 55),
        (AlertSeverity.HIGH, 40),
        (AlertSeverity.MEDIUM, 25),
        (AlertSeverity.LOW, 10),
        (AlertSeverity.INFO, 5),
    ],
)
def test_severity_base_scores(severity: AlertSeverity, expected_base: int) -> None:
    service = RiskScoreService()
    res = service.calculate(
        RiskScoreInput(severity=severity, asset_tiers=(CriticalityTier.TIER_3,))
    )
    assert SEVERITY_BASE_SCORES[severity] == expected_base
    assert res.base_severity_score == expected_base
    assert res.risk_score == expected_base + 5


@pytest.mark.parametrize(
    ("tier", "expected_asset_score"),
    [
        (CriticalityTier.TIER_0, 25),
        (CriticalityTier.TIER_1, 18),
        (CriticalityTier.TIER_2, 12),
        (CriticalityTier.TIER_3, 5),
        (CriticalityTier.UNKNOWN, 8),
    ],
)
def test_asset_criticality_tiers(tier: CriticalityTier, expected_asset_score: int) -> None:
    service = RiskScoreService()
    res = service.calculate(
        RiskScoreInput(severity=AlertSeverity.INFO, asset_tiers=(tier,))
    )
    assert ASSET_CRITICALITY_SCORES[tier] == expected_asset_score
    assert res.asset_criticality_score == expected_asset_score
    assert res.risk_score == 5 + expected_asset_score


def test_architecture_example_1_correlated_attack_on_tier0() -> None:
    """Docs 02-ARQUITETURA example 1: High(40) + Tier0(25) + 3tools&2tactics(25) = 90."""
    service = RiskScoreService()
    res = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.HIGH,
            asset_tiers=(CriticalityTier.TIER_3, CriticalityTier.TIER_0),
            distinct_tools_count=3,
            distinct_mitre_tactics_count=2,
        )
    )
    assert res.risk_score == 90
    assert res.priority_band == "critical"
    assert res.queue_type == QueueType.TRIAGE


def test_architecture_example_2_layer1_expected_baseline() -> None:
    """Docs 02-ARQUITETURA example 2: Medium(25) + Tier1(18) - Layer1(30) = 13."""
    service = RiskScoreService()
    res = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.MEDIUM,
            asset_tiers=(CriticalityTier.TIER_1,),
            layer1_rule_matched=True,
        )
    )
    assert res.historical_factor_score == 30
    assert res.risk_score == 13
    assert res.priority_band == "low"
    assert res.queue_type == QueueType.EXPECTED_BASELINE
    assert res.spike_override_applied is False


def test_architecture_example_3_spike_override_forces_critical_85_and_triage() -> None:
    """Docs 02-ARQUITETURA example 3: Spike ignores Layer 1 and forces >= 85 in triage."""
    service = RiskScoreService()
    res = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.MEDIUM,
            asset_tiers=(CriticalityTier.TIER_1,),
            layer1_rule_matched=True,
            spike_detected=True,
        )
    )
    assert res.historical_factor_score == 0
    assert res.risk_score == 85
    assert res.priority_band == "critical"
    assert res.queue_type == QueueType.TRIAGE
    assert res.spike_override_applied is True


def test_layer2_and_recurrent_true_positive_factors() -> None:
    service = RiskScoreService()

    layer2_res = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.HIGH,
            asset_tiers=(CriticalityTier.TIER_2,),
            layer2_benign_match=True,
        )
    )
    assert layer2_res.historical_factor_score == 15
    assert layer2_res.risk_score == 37
    assert layer2_res.queue_type == QueueType.TRIAGE

    tp_res = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.HIGH,
            asset_tiers=(CriticalityTier.TIER_2,),
            recurrent_true_positive=True,
        )
    )
    assert tp_res.historical_factor_score == -10
    assert tp_res.risk_score == 62


def test_score_clamping_to_0_and_100() -> None:
    service = RiskScoreService()

    low_clamped = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.INFO,
            asset_tiers=(CriticalityTier.TIER_3,),
            layer1_rule_matched=True,
        )
    )
    assert low_clamped.risk_score == 0

    high_clamped = service.calculate(
        RiskScoreInput(
            severity=AlertSeverity.CRITICAL,
            asset_tiers=(CriticalityTier.TIER_0,),
            distinct_tools_count=4,
            distinct_mitre_tactics_count=3,
            recurrent_true_positive=True,
        )
    )
    assert high_clamped.correlation_bonus_score == 25
    assert high_clamped.risk_score == 100


def test_priority_band_boundaries() -> None:
    assert classify_priority_band(80) == "critical"
    assert classify_priority_band(79) == "high"
    assert classify_priority_band(60) == "high"
    assert classify_priority_band(59) == "medium"
    assert classify_priority_band(35) == "medium"
    assert classify_priority_band(34) == "low"
    assert classify_priority_band(0) == "low"
