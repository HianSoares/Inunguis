"""Immutable SHA-256 hash-chained audit trail service and integrity verifier."""

import hashlib
import hmac
import ipaddress
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditActorType, AuditLog
from app.repositories.audit_repo import AuditRepository
from app.schemas.audit import (
    AuditChainVerificationResponse,
    AuditLogListResponse,
    AuditLogResponse,
)

GENESIS_PREV_HASH = "0" * 64


def sanitize_source_ip(raw_ip: str | None) -> str | None:
    """Validate and normalize IPv4/IPv6 strings for PostgreSQL INET storage."""
    if raw_ip is None:
        return None
    candidate = raw_ip.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    sequence_num: int,
    created_at: datetime,
    actor_type: str,
    actor_id: uuid.UUID | None,
    action: str,
    target_type: str,
    target_id: str,
    details: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 digest linking each audit entry to its predecessor."""
    timestamp = created_at.astimezone(UTC).isoformat(timespec="microseconds")
    actor = f"{actor_type}:{actor_id}" if actor_id is not None else f"{actor_type}:none"
    target = f"{target_type}:{target_id}"
    canonical_details = json.dumps(
        details,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    payload = "|".join(
        [
            prev_hash,
            str(sequence_num),
            timestamp,
            actor,
            action,
            target,
            canonical_details,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_audit_chain(entries: Sequence[AuditLog]) -> AuditChainVerificationResponse:
    """Verify sequence contiguity, prev_hash links, and SHA-256 digests across audit entries."""
    if not entries:
        return AuditChainVerificationResponse(
            is_valid=True,
            checked_count=0,
            first_sequence_num=None,
            last_sequence_num=None,
            broken_at_sequence_num=None,
            failure_reason=None,
        )

    first_seq = entries[0].sequence_num
    last_seq = entries[-1].sequence_num
    expected_seq = 1
    expected_prev_hash = GENESIS_PREV_HASH

    for entry in entries:
        if entry.sequence_num != expected_seq:
            return AuditChainVerificationResponse(
                is_valid=False,
                checked_count=len(entries),
                first_sequence_num=first_seq,
                last_sequence_num=last_seq,
                broken_at_sequence_num=entry.sequence_num,
                failure_reason="sequence_gap",
            )

        if not hmac.compare_digest(entry.prev_hash, expected_prev_hash):
            return AuditChainVerificationResponse(
                is_valid=False,
                checked_count=len(entries),
                first_sequence_num=first_seq,
                last_sequence_num=last_seq,
                broken_at_sequence_num=entry.sequence_num,
                failure_reason="prev_hash_mismatch",
            )

        expected_hash = compute_audit_entry_hash(
            prev_hash=entry.prev_hash,
            sequence_num=entry.sequence_num,
            created_at=entry.created_at,
            actor_type=entry.actor_type,
            actor_id=entry.actor_id,
            action=entry.action,
            target_type=entry.target_type,
            target_id=entry.target_id,
            details=dict(entry.details),
        )
        if not hmac.compare_digest(entry.entry_hash, expected_hash):
            return AuditChainVerificationResponse(
                is_valid=False,
                checked_count=len(entries),
                first_sequence_num=first_seq,
                last_sequence_num=last_seq,
                broken_at_sequence_num=entry.sequence_num,
                failure_reason="entry_hash_mismatch",
            )

        expected_seq += 1
        expected_prev_hash = entry.entry_hash

    return AuditChainVerificationResponse(
        is_valid=True,
        checked_count=len(entries),
        first_sequence_num=first_seq,
        last_sequence_num=last_seq,
        broken_at_sequence_num=None,
        failure_reason=None,
    )


class AuditService:
    """Append hash-chained audit logs under advisory locking and verify chain integrity."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = AuditRepository(session)

    async def record_event(
        self,
        *,
        actor_type: AuditActorType,
        action: str,
        target_type: str,
        target_id: str,
        actor_id: uuid.UUID | None = None,
        source_ip: str | None = None,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
        created_at: datetime | None = None,
    ) -> AuditLog:
        """Append a chained AuditLog entry inside the caller's transaction."""
        await self._repo.acquire_chain_lock()
        latest = await self._repo.get_latest_entry()

        prev_hash = latest.entry_hash if latest is not None else GENESIS_PREV_HASH
        next_seq = latest.sequence_num + 1 if latest is not None else 1

        resolved_corr_id: str | None = None
        if correlation_id is not None and correlation_id.strip():
            resolved_corr_id = correlation_id.strip()[:64]
        else:
            ctx_corr = structlog.contextvars.get_contextvars().get("correlation_id")
            if isinstance(ctx_corr, str) and ctx_corr.strip():
                resolved_corr_id = ctx_corr.strip()[:64]

        ts = (created_at or datetime.now(tz=UTC)).astimezone(UTC)
        safe_details = dict(details) if details is not None else {}
        entry_hash = compute_audit_entry_hash(
            prev_hash=prev_hash,
            sequence_num=next_seq,
            created_at=ts,
            actor_type=actor_type.value,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=safe_details,
        )

        entry = AuditLog(
            sequence_num=next_seq,
            actor_id=actor_id,
            actor_type=actor_type.value,
            action=action,
            target_type=target_type,
            target_id=target_id,
            source_ip=sanitize_source_ip(source_ip),
            correlation_id=resolved_corr_id,
            details=safe_details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=ts,
        )
        return await self._repo.append_entry(entry)

    async def list_logs(
        self,
        *,
        action: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        actor_type: AuditActorType | None = None,
        actor_id: uuid.UUID | None = None,
        correlation_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AuditLogListResponse:
        """List audit log records with parameterized filters and pagination."""
        entries, total = await self._repo.list_logs(
            action=action,
            target_type=target_type,
            target_id=target_id,
            actor_type=actor_type,
            actor_id=actor_id,
            correlation_id=correlation_id,
            limit=limit,
            offset=offset,
        )
        return AuditLogListResponse(
            items=[AuditLogResponse.model_validate(entry) for entry in entries],
            total=total,
            limit=limit,
            offset=offset,
        )

    async def verify_chain(self) -> AuditChainVerificationResponse:
        """Verify cryptographic continuity across every entry in audit_logs."""
        entries = await self._repo.list_all_ordered()
        return verify_audit_chain(entries)
