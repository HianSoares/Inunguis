"""Layer 1 deterministic learning service: candidate evaluation, validation, and routing."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Alert,
    AuditActorType,
    LearnedRule,
    LearnedRuleStatus,
    QueueType,
    RuleClassification,
    SourceTool,
    TriageClassification,
)
from app.repositories.alert_repo import AlertRepository
from app.repositories.learned_rule_repo import LearnedRuleRepository
from app.services.audit_service import AuditService
from app.services.fingerprint import build_pattern_summary
from app.services.risk_score import RiskScoreService
from app.services.spike_detector import SpikeDetectorService

ALLOWED_TTL_DAYS: frozenset[int] = frozenset({30, 60, 90})
LAYER1_HISTORICAL_FACTOR = 30
DEFAULT_CANDIDATE_THRESHOLD = 3
DEFAULT_CANDIDATE_WINDOW_DAYS = 30
DEFAULT_CANDIDATE_TTL_DAYS = 30


class InvalidLearnedRuleError(ValueError):
    """Raised when a learned rule violates TTL, threshold, or uniqueness invariants."""


def validate_ttl_days(ttl_days: int) -> int:
    """Enforce mandatory TTL choices of 30, 60, or 90 days."""
    if ttl_days not in ALLOWED_TTL_DAYS:
        raise InvalidLearnedRuleError("ttl_days must be one of 30, 60, or 90 days.")
    return ttl_days


def validate_spike_thresholds(
    *,
    baseline_count_per_hour: int,
    spike_multiplier: Decimal,
    spike_min_absolute: int,
) -> None:
    """Validate spike detector thresholds against learned_rules table constraints."""
    if baseline_count_per_hour < 1:
        raise InvalidLearnedRuleError("baseline_count_per_hour must be >= 1.")
    if spike_multiplier < Decimal("1.50"):
        raise InvalidLearnedRuleError("spike_multiplier must be >= 1.50.")
    if spike_min_absolute < 5:
        raise InvalidLearnedRuleError("spike_min_absolute must be >= 5.")


@dataclass(frozen=True, slots=True)
class Layer1MatchResult:
    """Outcome of evaluating an ingested alert against active Layer 1 learned rules."""

    matched: bool
    rule_id: uuid.UUID | None
    rule_name: str | None
    historical_factor_score: int
    queue_type: QueueType
    risk_score: int
    spike_detected: bool = False


@dataclass(frozen=True, slots=True)
class CandidateEvaluationResult:
    """Outcome of evaluating recurring benign/FP closures for Layer 1 candidate creation."""

    eligible: bool
    created: bool
    reason: str
    rule_id: uuid.UUID | None
    closure_count: int


@dataclass(frozen=True, slots=True)
class RuleExpirationSummary:
    """Summary of active Layer 1 rules transitioned to expired by TTL maintenance."""

    expired_count: int
    expired_rule_ids: tuple[uuid.UUID, ...]
    checked_at: datetime


class Layer1LearningService:
    """Manage Layer 1 learned rules lifecycle, candidate proposal, and alert routing."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        risk_service: RiskScoreService | None = None,
        audit_service: AuditService | None = None,
        spike_detector: SpikeDetectorService | None = None,
    ) -> None:
        self._session = session
        self._repo = LearnedRuleRepository(session)
        self._alert_repo = AlertRepository(session)
        self._risk_service = risk_service or RiskScoreService()
        self._audit_service = audit_service or AuditService(session)
        self._spike_detector = spike_detector

    async def create_rule(
        self,
        *,
        fingerprint_hash: str,
        source_tool: SourceTool,
        rule_name: str,
        pattern_summary: dict[str, Any],
        default_classification: RuleClassification,
        justification_template: str,
        ttl_days: int,
        created_by: uuid.UUID,
        status: LearnedRuleStatus = LearnedRuleStatus.PENDING_APPROVAL,
        approved_by: uuid.UUID | None = None,
        baseline_count_per_hour: int = 5,
        spike_multiplier: Decimal = Decimal("3.00"),
        spike_min_absolute: int = 15,
        now: datetime | None = None,
    ) -> LearnedRule:
        """Validate, stage, and audit a new learned rule without committing the outer TX."""
        validate_ttl_days(ttl_days)
        validate_spike_thresholds(
            baseline_count_per_hour=baseline_count_per_hour,
            spike_multiplier=spike_multiplier,
            spike_min_absolute=spike_min_absolute,
        )
        if not rule_name.strip():
            raise InvalidLearnedRuleError("rule_name must not be blank.")
        if not justification_template.strip():
            raise InvalidLearnedRuleError("justification_template must not be blank.")

        existing = await self._repo.get_by_fingerprint(fingerprint_hash)
        if existing is not None:
            raise InvalidLearnedRuleError(
                f"A learned rule already exists for fingerprint {fingerprint_hash}."
            )

        ts = (now or datetime.now(tz=UTC)).astimezone(UTC)
        activated_at: datetime | None = None
        expires_at: datetime | None = None
        if status == LearnedRuleStatus.ACTIVE:
            activated_at = ts
            expires_at = ts + timedelta(days=ttl_days)

        rule = LearnedRule(
            fingerprint_hash=fingerprint_hash,
            source_tool=source_tool.value,
            rule_name=rule_name.strip()[:255],
            pattern_summary=dict(pattern_summary),
            default_classification=default_classification.value,
            justification_template=justification_template.strip(),
            status=status.value,
            ttl_days=ttl_days,
            activated_at=activated_at,
            expires_at=expires_at,
            baseline_count_per_hour=baseline_count_per_hour,
            spike_multiplier=spike_multiplier,
            spike_min_absolute=spike_min_absolute,
            created_by=created_by,
            approved_by=approved_by,
        )
        created = await self._repo.create_rule(rule)

        actor_type = (
            AuditActorType.USER
            if status == LearnedRuleStatus.PENDING_APPROVAL
            else AuditActorType.SYSTEM
        )
        await self._audit_service.record_event(
            actor_type=actor_type,
            actor_id=approved_by or created_by,
            action="learned_rule.created",
            target_type="learned_rule",
            target_id=str(created.id),
            details={
                "fingerprint_hash": created.fingerprint_hash,
                "source_tool": created.source_tool,
                "status": created.status,
                "ttl_days": created.ttl_days,
                "default_classification": created.default_classification,
            },
            created_at=ts,
        )
        return created

    async def apply_active_rule_to_alert(
        self,
        alert: Alert,
        *,
        now: datetime | None = None,
    ) -> Layer1MatchResult:
        """Route a newly ingested alert to expected_baseline if an active rule matches."""
        if alert.spike_detected:
            return Layer1MatchResult(
                matched=False,
                rule_id=None,
                rule_name=None,
                historical_factor_score=0,
                queue_type=QueueType.TRIAGE,
                risk_score=alert.risk_score,
            )

        rule = await self._repo.get_active_rule_for_fingerprint(
            alert.fingerprint_hash,
            now=now,
        )
        if rule is None:
            return Layer1MatchResult(
                matched=False,
                rule_id=None,
                rule_name=None,
                historical_factor_score=0,
                queue_type=QueueType(alert.queue_type),
                risk_score=alert.risk_score,
            )

        if self._spike_detector is not None:
            spike_res = await self._spike_detector.record_and_evaluate(
                fingerprint_hash=alert.fingerprint_hash,
                event_id=str(alert.id),
                baseline_count_per_hour=rule.baseline_count_per_hour,
                spike_multiplier=rule.spike_multiplier,
                spike_min_absolute=rule.spike_min_absolute,
                event_time=now,
            )
            if spike_res.is_spike:
                forced_score = self._risk_service.recalculate_from_components(
                    base_severity_score=alert.base_severity_score,
                    asset_criticality_score=alert.asset_criticality_score,
                    correlation_bonus_score=alert.correlation_bonus_score,
                    historical_factor_score=0,
                    spike_detected=True,
                )
                alert.spike_detected = True
                alert.matched_rule_id = None
                alert.historical_factor_score = 0
                alert.queue_type = QueueType.TRIAGE.value
                alert.risk_score = forced_score
                await self._session.flush()
                await self._repo.increment_spike_count(rule.id)
                await self._audit_service.record_event(
                    actor_type=AuditActorType.SYSTEM,
                    action="spike.detected",
                    target_type="alert",
                    target_id=str(alert.id),
                    details={
                        "rule_id": str(rule.id),
                        "fingerprint_hash": alert.fingerprint_hash,
                        "observed_count": spike_res.observed_count,
                        "threshold": str(spike_res.threshold),
                        "window_minutes": spike_res.window_minutes,
                        "forced_risk_score": forced_score,
                        "queue_type": QueueType.TRIAGE.value,
                    },
                    created_at=now,
                )
                return Layer1MatchResult(
                    matched=False,
                    rule_id=rule.id,
                    rule_name=rule.rule_name,
                    historical_factor_score=0,
                    queue_type=QueueType.TRIAGE,
                    risk_score=forced_score,
                    spike_detected=True,
                )

        new_risk_score = self._risk_service.recalculate_from_components(
            base_severity_score=alert.base_severity_score,
            asset_criticality_score=alert.asset_criticality_score,
            correlation_bonus_score=alert.correlation_bonus_score,
            historical_factor_score=LAYER1_HISTORICAL_FACTOR,
            spike_detected=False,
        )
        alert.historical_factor_score = LAYER1_HISTORICAL_FACTOR
        alert.risk_score = new_risk_score
        alert.queue_type = QueueType.EXPECTED_BASELINE.value
        alert.matched_rule_id = rule.id
        await self._session.flush()
        await self._repo.increment_hit_count(rule.id)

        return Layer1MatchResult(
            matched=True,
            rule_id=rule.id,
            rule_name=rule.rule_name,
            historical_factor_score=LAYER1_HISTORICAL_FACTOR,
            queue_type=QueueType.EXPECTED_BASELINE,
            risk_score=new_risk_score,
        )

    async def evaluate_alert_by_id(
        self,
        alert_id: uuid.UUID,
        *,
        now: datetime | None = None,
    ) -> Layer1MatchResult | None:
        """Load an ingested alert by ID and apply active Layer 1 rule routing."""
        alert = await self._alert_repo.get_by_id(alert_id)
        if alert is None:
            return None
        return await self.apply_active_rule_to_alert(alert, now=now)

    async def evaluate_candidate_after_closure(
        self,
        *,
        alert: Alert,
        analyst_id: uuid.UUID,
        classification: TriageClassification,
        justification: str,
        threshold: int = DEFAULT_CANDIDATE_THRESHOLD,
        window_days: int = DEFAULT_CANDIDATE_WINDOW_DAYS,
        default_ttl_days: int = DEFAULT_CANDIDATE_TTL_DAYS,
        now: datetime | None = None,
    ) -> CandidateEvaluationResult:
        """Propose a pending_approval learned rule after recurring benign/FP closures."""
        if classification not in {
            TriageClassification.BENIGN_EXPECTED,
            TriageClassification.FALSE_POSITIVE,
        }:
            return CandidateEvaluationResult(
                eligible=False,
                created=False,
                reason="classification_not_eligible",
                rule_id=None,
                closure_count=0,
            )

        existing = await self._repo.get_by_fingerprint(alert.fingerprint_hash)
        if existing is not None:
            return CandidateEvaluationResult(
                eligible=True,
                created=False,
                reason="rule_already_exists",
                rule_id=existing.id,
                closure_count=0,
            )

        stats = await self._repo.get_recent_closure_stats(
            alert.fingerprint_hash,
            window_days=window_days,
            now=now,
        )
        if stats.has_recent_true_positive:
            return CandidateEvaluationResult(
                eligible=False,
                created=False,
                reason="recent_true_positive_conflict",
                rule_id=None,
                closure_count=stats.benign_or_fp_count,
            )

        if stats.benign_or_fp_count < threshold:
            return CandidateEvaluationResult(
                eligible=True,
                created=False,
                reason="below_threshold",
                rule_id=None,
                closure_count=stats.benign_or_fp_count,
            )

        dominant = stats.dominant_classification or RuleClassification(classification.value)
        source_tool = SourceTool(alert.source_tool)
        pattern_summary = build_pattern_summary(
            source_tool=source_tool,
            rule_id=alert.rule_id,
            category=alert.category,
            title=alert.title,
        )
        rule_name = f"{source_tool.value}:{alert.rule_id} - {alert.title}"[:255]

        created_rule = await self.create_rule(
            fingerprint_hash=alert.fingerprint_hash,
            source_tool=source_tool,
            rule_name=rule_name,
            pattern_summary=pattern_summary,
            default_classification=dominant,
            justification_template=justification,
            ttl_days=default_ttl_days,
            created_by=analyst_id,
            status=LearnedRuleStatus.PENDING_APPROVAL,
            now=now,
        )
        return CandidateEvaluationResult(
            eligible=True,
            created=True,
            reason="candidate_created",
            rule_id=created_rule.id,
            closure_count=stats.benign_or_fp_count,
        )

    async def expire_due_rules(self, *, now: datetime | None = None) -> RuleExpirationSummary:
        """Transition overdue active rules to expired and emit audit_logs records."""
        ts = (now or datetime.now(tz=UTC)).astimezone(UTC)
        due_rules = await self._repo.list_expired_active_rules(now=ts)
        expired_ids: list[uuid.UUID] = []

        for rule in due_rules:
            rule.status = LearnedRuleStatus.EXPIRED.value
            rule.updated_at = ts
            await self._session.flush()
            await self._audit_service.record_event(
                actor_type=AuditActorType.WORKER,
                actor_id=None,
                action="learned_rule.expired",
                target_type="learned_rule",
                target_id=str(rule.id),
                details={
                    "fingerprint_hash": rule.fingerprint_hash,
                    "source_tool": rule.source_tool,
                    "ttl_days": rule.ttl_days,
                    "expires_at": rule.expires_at.isoformat() if rule.expires_at else None,
                    "hit_count": rule.hit_count,
                },
                created_at=ts,
            )
            expired_ids.append(rule.id)

        return RuleExpirationSummary(
            expired_count=len(expired_ids),
            expired_rule_ids=tuple(expired_ids),
            checked_at=ts,
        )
