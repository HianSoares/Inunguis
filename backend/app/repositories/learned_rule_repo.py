"""SQLAlchemy repository for Layer 1 learned rules and closure history aggregation."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Alert,
    LearnedRule,
    LearnedRuleStatus,
    RuleClassification,
    TriageAction,
    TriageClassification,
    TriageHistory,
)


@dataclass(frozen=True, slots=True)
class ClosureStats:
    """Aggregated historical closures sharing a canonical alert fingerprint."""

    benign_or_fp_count: int
    dominant_classification: RuleClassification | None
    has_recent_true_positive: bool


class LearnedRuleRepository:
    """Persist and query Layer 1 deterministic learned rules."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, rule_id: uuid.UUID) -> LearnedRule | None:
        """Fetch a learned rule by primary key UUID."""
        result = await self._session.execute(select(LearnedRule).where(LearnedRule.id == rule_id))
        return result.scalar_one_or_none()

    async def get_by_ids(self, rule_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, LearnedRule]:
        """Batch fetch learned rules keyed by UUID to avoid N+1 inbox queries."""
        unique_ids = list(set(rule_ids))
        if not unique_ids:
            return {}
        stmt = select(LearnedRule).where(LearnedRule.id.in_(unique_ids))
        rules = list((await self._session.scalars(stmt)).all())
        return {rule.id: rule for rule in rules}

    async def list_expired_active_rules(
        self,
        *,
        now: datetime | None = None,
    ) -> list[LearnedRule]:
        """Fetch active rules whose mandatory TTL has expired (expires_at <= now)."""
        reference_now = (now or datetime.now(tz=UTC)).astimezone(UTC)
        stmt = (
            select(LearnedRule)
            .where(
                LearnedRule.status == LearnedRuleStatus.ACTIVE.value,
                LearnedRule.expires_at.is_not(None),
                LearnedRule.expires_at <= reference_now,
            )
            .order_by(LearnedRule.expires_at.asc())
        )
        return list((await self._session.scalars(stmt)).all())

    async def get_by_fingerprint(self, fingerprint_hash: str) -> LearnedRule | None:
        """Fetch an existing learned rule for the given SHA-256 fingerprint."""
        result = await self._session.execute(
            select(LearnedRule).where(LearnedRule.fingerprint_hash == fingerprint_hash)
        )
        return result.scalar_one_or_none()

    async def get_active_rule_for_fingerprint(
        self,
        fingerprint_hash: str,
        *,
        now: datetime | None = None,
    ) -> LearnedRule | None:
        """Return an active, non-expired learned rule matching fingerprint_hash."""
        reference_now = (now or datetime.now(tz=UTC)).astimezone(UTC)
        stmt = (
            select(LearnedRule)
            .where(
                LearnedRule.fingerprint_hash == fingerprint_hash,
                LearnedRule.status == LearnedRuleStatus.ACTIVE.value,
                or_(
                    LearnedRule.expires_at.is_(None),
                    LearnedRule.expires_at > reference_now,
                ),
            )
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_rule(self, rule: LearnedRule) -> LearnedRule:
        """Stage and flush a new learned rule without committing the outer transaction."""
        self._session.add(rule)
        await self._session.flush()
        return rule

    async def increment_hit_count(self, rule_id: uuid.UUID) -> None:
        """Atomically increment hit_count for an active matched rule."""
        stmt = (
            update(LearnedRule)
            .where(LearnedRule.id == rule_id)
            .values(
                hit_count=LearnedRule.hit_count + 1,
                updated_at=func.now(),
            )
        )
        await self._session.execute(stmt)

    async def increment_spike_count(self, rule_id: uuid.UUID) -> None:
        """Atomically increment spike_count when a baseline rule suffers a spike breach."""
        stmt = (
            update(LearnedRule)
            .where(LearnedRule.id == rule_id)
            .values(
                spike_count=LearnedRule.spike_count + 1,
                updated_at=func.now(),
            )
        )
        await self._session.execute(stmt)

    async def get_recent_closure_stats(
        self,
        fingerprint_hash: str,
        *,
        window_days: int = 30,
        now: datetime | None = None,
    ) -> ClosureStats:
        """Count benign/FP closures and detect recent true_positive conflicts."""
        reference_now = (now or datetime.now(tz=UTC)).astimezone(UTC)
        cutoff = reference_now - timedelta(days=window_days)

        stmt = (
            select(TriageHistory.classification)
            .join(Alert, TriageHistory.alert_id == Alert.id)
            .where(
                Alert.fingerprint_hash == fingerprint_hash,
                TriageHistory.action == TriageAction.CLOSE.value,
                TriageHistory.created_at >= cutoff,
            )
        )
        rows = list((await self._session.scalars(stmt)).all())

        benign_count = 0
        fp_count = 0
        has_tp = False

        for classification in rows:
            if classification == TriageClassification.BENIGN_EXPECTED.value:
                benign_count += 1
            elif classification == TriageClassification.FALSE_POSITIVE.value:
                fp_count += 1
            elif classification == TriageClassification.TRUE_POSITIVE.value:
                has_tp = True

        total_benign_fp = benign_count + fp_count
        dominant: RuleClassification | None = None
        if total_benign_fp > 0:
            dominant = (
                RuleClassification.BENIGN_EXPECTED
                if benign_count >= fp_count
                else RuleClassification.FALSE_POSITIVE
            )

        return ClosureStats(
            benign_or_fp_count=total_benign_fp,
            dominant_classification=dominant,
            has_recent_true_positive=has_tp,
        )
