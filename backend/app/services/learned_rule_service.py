"""Governance service for approving, renewing, tuning spike thresholds, and revoking rules."""

import math
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    AuditActorType,
    LearnedRule,
    LearnedRuleStatus,
    RuleClassification,
    SourceTool,
)
from app.repositories.learned_rule_repo import LearnedRuleRepository
from app.schemas.learned_rule import (
    ApproveLearnedRuleRequest,
    LearnedRuleListResponse,
    LearnedRuleResponse,
    RenewLearnedRuleRequest,
    RevokeLearnedRuleRequest,
    UpdateSpikeConfigRequest,
)
from app.services.audit_service import AuditService
from app.services.learning_layer1 import validate_spike_thresholds, validate_ttl_days


class LearnedRuleNotFoundError(LookupError):
    """Raised when the target learned rule UUID does not exist."""


class InvalidRuleTransitionError(ValueError):
    """Raised when a governance transition is invalid for the rule's current status."""


class LearnedRuleGovernanceService:
    """Orchestrate Layer 1 rule lifecycle transitions with immutable SHA-256 auditing."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = LearnedRuleRepository(session)
        self._audit_service = AuditService(session)

    @staticmethod
    def _compute_ttl_remaining_days(
        expires_at: datetime | None,
        *,
        now: datetime,
    ) -> int | None:
        if expires_at is None:
            return None
        delta_seconds = (expires_at.astimezone(UTC) - now.astimezone(UTC)).total_seconds()
        if delta_seconds <= 0:
            return 0
        return math.ceil(delta_seconds / 86400)

    def _to_response(
        self,
        rule: LearnedRule,
        *,
        usernames: dict[uuid.UUID, str],
        now: datetime,
    ) -> LearnedRuleResponse:
        return LearnedRuleResponse(
            id=rule.id,
            fingerprint_hash=rule.fingerprint_hash,
            source_tool=SourceTool(rule.source_tool),
            rule_name=rule.rule_name,
            pattern_summary=dict(rule.pattern_summary),
            default_classification=RuleClassification(rule.default_classification),
            justification_template=rule.justification_template,
            status=LearnedRuleStatus(rule.status),
            ttl_days=rule.ttl_days,
            activated_at=rule.activated_at,
            expires_at=rule.expires_at,
            ttl_remaining_days=self._compute_ttl_remaining_days(rule.expires_at, now=now),
            baseline_count_per_hour=rule.baseline_count_per_hour,
            spike_multiplier=float(rule.spike_multiplier),
            spike_min_absolute=rule.spike_min_absolute,
            hit_count=rule.hit_count,
            spike_count=rule.spike_count,
            created_by=rule.created_by,
            created_by_username=usernames.get(rule.created_by),
            approved_by=rule.approved_by,
            approved_by_username=(
                usernames.get(rule.approved_by) if rule.approved_by is not None else None
            ),
            created_at=rule.created_at,
            updated_at=rule.updated_at,
        )

    async def _build_single_response(self, rule: LearnedRule) -> LearnedRuleResponse:
        user_ids: list[uuid.UUID] = [rule.created_by]
        if rule.approved_by is not None:
            user_ids.append(rule.approved_by)
        usernames = await self._repo.get_usernames_by_ids(user_ids)
        return self._to_response(rule, usernames=usernames, now=datetime.now(tz=UTC))

    async def list_rules(
        self,
        *,
        status: LearnedRuleStatus | None = None,
        source_tool: SourceTool | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> LearnedRuleListResponse:
        """List learned rules filtered by status, source_tool, or search string."""
        rules, total, counts_by_status = await self._repo.list_rules(
            status=status,
            source_tool=source_tool,
            search=search,
            limit=limit,
            offset=offset,
        )
        user_ids: list[uuid.UUID] = []
        for rule in rules:
            user_ids.append(rule.created_by)
            if rule.approved_by is not None:
                user_ids.append(rule.approved_by)
        usernames = await self._repo.get_usernames_by_ids(user_ids)
        now = datetime.now(tz=UTC)
        items = [self._to_response(rule, usernames=usernames, now=now) for rule in rules]
        return LearnedRuleListResponse(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
            counts_by_status=counts_by_status,
        )

    async def get_rule(self, rule_id: uuid.UUID) -> LearnedRuleResponse:
        """Fetch a single learned rule with creator/approver usernames."""
        rule = await self._repo.get_by_id(rule_id)
        if rule is None:
            raise LearnedRuleNotFoundError(f"Learned rule {rule_id} not found.")
        return await self._build_single_response(rule)

    async def approve_rule(
        self,
        rule_id: uuid.UUID,
        payload: ApproveLearnedRuleRequest,
        *,
        actor_id: uuid.UUID,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> LearnedRuleResponse:
        """Activate a pending_approval rule with explicit TTL (30/60/90d) and audit."""
        rule = await self._repo.get_by_id(rule_id)
        if rule is None:
            raise LearnedRuleNotFoundError(f"Learned rule {rule_id} not found.")
        if rule.status != LearnedRuleStatus.PENDING_APPROVAL.value:
            raise InvalidRuleTransitionError(
                f"Only pending_approval rules can be approved (current: {rule.status})."
            )

        validate_ttl_days(payload.ttl_days)
        new_baseline = (
            payload.baseline_count_per_hour
            if payload.baseline_count_per_hour is not None
            else rule.baseline_count_per_hour
        )
        new_multiplier = (
            payload.spike_multiplier
            if payload.spike_multiplier is not None
            else rule.spike_multiplier
        )
        new_min_abs = (
            payload.spike_min_absolute
            if payload.spike_min_absolute is not None
            else rule.spike_min_absolute
        )
        validate_spike_thresholds(
            baseline_count_per_hour=new_baseline,
            spike_multiplier=new_multiplier,
            spike_min_absolute=new_min_abs,
        )

        now = datetime.now(tz=UTC)
        rule.status = LearnedRuleStatus.ACTIVE.value
        rule.ttl_days = payload.ttl_days
        rule.activated_at = now
        rule.expires_at = now + timedelta(days=payload.ttl_days)
        rule.baseline_count_per_hour = new_baseline
        rule.spike_multiplier = new_multiplier
        rule.spike_min_absolute = new_min_abs
        rule.approved_by = actor_id
        rule.updated_at = now
        await self._session.flush()

        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=actor_id,
            action="learned_rule.approved",
            target_type="learned_rule",
            target_id=str(rule.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "fingerprint_hash": rule.fingerprint_hash,
                "ttl_days": rule.ttl_days,
                "expires_at": rule.expires_at.isoformat(),
                "baseline_count_per_hour": rule.baseline_count_per_hour,
                "spike_multiplier": str(rule.spike_multiplier),
                "spike_min_absolute": rule.spike_min_absolute,
                "justification": payload.justification.strip() if payload.justification else None,
            },
            created_at=now,
        )
        await self._session.commit()
        return await self._build_single_response(rule)

    async def renew_rule(
        self,
        rule_id: uuid.UUID,
        payload: RenewLearnedRuleRequest,
        *,
        actor_id: uuid.UUID,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> LearnedRuleResponse:
        """Renew TTL (30/60/90d) on an active or expired learned rule."""
        rule = await self._repo.get_by_id(rule_id)
        if rule is None:
            raise LearnedRuleNotFoundError(f"Learned rule {rule_id} not found.")
        if rule.status not in {
            LearnedRuleStatus.ACTIVE.value,
            LearnedRuleStatus.EXPIRED.value,
        }:
            raise InvalidRuleTransitionError(
                f"Only active or expired rules can be renewed (current: {rule.status})."
            )

        validate_ttl_days(payload.ttl_days)
        now = datetime.now(tz=UTC)
        previous_status = rule.status
        previous_expires_at = rule.expires_at.isoformat() if rule.expires_at else None

        rule.status = LearnedRuleStatus.ACTIVE.value
        rule.ttl_days = payload.ttl_days
        if rule.activated_at is None:
            rule.activated_at = now
        rule.expires_at = now + timedelta(days=payload.ttl_days)
        rule.approved_by = actor_id
        rule.updated_at = now
        await self._session.flush()

        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=actor_id,
            action="learned_rule.renewed",
            target_type="learned_rule",
            target_id=str(rule.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "previous_status": previous_status,
                "previous_expires_at": previous_expires_at,
                "ttl_days": rule.ttl_days,
                "new_expires_at": rule.expires_at.isoformat(),
                "justification": payload.justification.strip() if payload.justification else None,
            },
            created_at=now,
        )
        await self._session.commit()
        return await self._build_single_response(rule)

    async def update_spike_config(
        self,
        rule_id: uuid.UUID,
        payload: UpdateSpikeConfigRequest,
        *,
        actor_id: uuid.UUID,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> LearnedRuleResponse:
        """Adjust baseline and spike thresholds on a non-revoked learned rule."""
        rule = await self._repo.get_by_id(rule_id)
        if rule is None:
            raise LearnedRuleNotFoundError(f"Learned rule {rule_id} not found.")
        if rule.status == LearnedRuleStatus.REVOKED.value:
            raise InvalidRuleTransitionError(
                "Revoked rules cannot have spike thresholds modified."
            )

        validate_spike_thresholds(
            baseline_count_per_hour=payload.baseline_count_per_hour,
            spike_multiplier=payload.spike_multiplier,
            spike_min_absolute=payload.spike_min_absolute,
        )
        now = datetime.now(tz=UTC)
        prev_baseline = rule.baseline_count_per_hour
        prev_multiplier = str(rule.spike_multiplier)
        prev_min_abs = rule.spike_min_absolute

        rule.baseline_count_per_hour = payload.baseline_count_per_hour
        rule.spike_multiplier = payload.spike_multiplier
        rule.spike_min_absolute = payload.spike_min_absolute
        rule.updated_at = now
        await self._session.flush()

        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=actor_id,
            action="learned_rule.spike_updated",
            target_type="learned_rule",
            target_id=str(rule.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "previous_baseline_count_per_hour": prev_baseline,
                "previous_spike_multiplier": prev_multiplier,
                "previous_spike_min_absolute": prev_min_abs,
                "new_baseline_count_per_hour": rule.baseline_count_per_hour,
                "new_spike_multiplier": str(rule.spike_multiplier),
                "new_spike_min_absolute": rule.spike_min_absolute,
                "justification": payload.justification.strip() if payload.justification else None,
            },
            created_at=now,
        )
        await self._session.commit()
        return await self._build_single_response(rule)

    async def revoke_rule(
        self,
        rule_id: uuid.UUID,
        payload: RevokeLearnedRuleRequest,
        *,
        actor_id: uuid.UUID,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> LearnedRuleResponse:
        """Permanently revoke a learned rule and emit audit trail event."""
        rule = await self._repo.get_by_id(rule_id)
        if rule is None:
            raise LearnedRuleNotFoundError(f"Learned rule {rule_id} not found.")
        if rule.status == LearnedRuleStatus.REVOKED.value:
            raise InvalidRuleTransitionError("Learned rule is already revoked.")

        now = datetime.now(tz=UTC)
        previous_status = rule.status
        rule.status = LearnedRuleStatus.REVOKED.value
        rule.updated_at = now
        await self._session.flush()

        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=actor_id,
            action="learned_rule.revoked",
            target_type="learned_rule",
            target_id=str(rule.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "previous_status": previous_status,
                "fingerprint_hash": rule.fingerprint_hash,
                "justification": payload.justification,
            },
            created_at=now,
        )
        await self._session.commit()
        return await self._build_single_response(rule)
