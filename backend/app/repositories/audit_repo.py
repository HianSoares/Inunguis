"""SQLAlchemy repository for append-only audit logs with advisory chain locking."""

import uuid

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditActorType, AuditLog

_AUDIT_CHAIN_ADVISORY_LOCK_KEY = 734291001


class AuditRepository:
    """Persist and query hash-chained entries in audit_logs."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def acquire_chain_lock(self) -> None:
        """Serialize hash-chain tip reads/appends inside the active DB transaction."""
        stmt = text("SELECT pg_advisory_xact_lock(:lock_key)").bindparams(
            lock_key=_AUDIT_CHAIN_ADVISORY_LOCK_KEY
        )
        await self._session.execute(stmt)

    async def get_latest_entry(self) -> AuditLog | None:
        """Fetch the most recent audit entry ordered by sequence_num DESC."""
        stmt = select(AuditLog).order_by(AuditLog.sequence_num.desc()).limit(1)
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    async def append_entry(self, entry: AuditLog) -> AuditLog:
        """Stage, flush, and synchronize the PostgreSQL identity sequence for audit_logs."""
        self._session.add(entry)
        await self._session.flush()
        if entry.sequence_num is not None:
            sync_stmt = text(
                "SELECT setval("
                "pg_get_serial_sequence('audit_logs', 'sequence_num'), "
                ":seq_val, true)"
            ).bindparams(seq_val=entry.sequence_num)
            await self._session.execute(sync_stmt)
        return entry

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
    ) -> tuple[list[AuditLog], int]:
        """Return paginated audit log entries ordered newest first."""
        conditions = []
        if action is not None and action.strip():
            conditions.append(AuditLog.action == action.strip())
        if target_type is not None and target_type.strip():
            conditions.append(AuditLog.target_type == target_type.strip())
        if target_id is not None and target_id.strip():
            conditions.append(AuditLog.target_id == target_id.strip())
        if actor_type is not None:
            conditions.append(AuditLog.actor_type == actor_type.value)
        if actor_id is not None:
            conditions.append(AuditLog.actor_id == actor_id)
        if correlation_id is not None and correlation_id.strip():
            conditions.append(AuditLog.correlation_id == correlation_id.strip())

        count_stmt = select(func.count()).select_from(AuditLog).where(*conditions)
        total = int((await self._session.scalar(count_stmt)) or 0)

        items_stmt = (
            select(AuditLog)
            .where(*conditions)
            .order_by(AuditLog.sequence_num.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.scalars(items_stmt)).all())
        return items, total

    async def list_all_ordered(self) -> list[AuditLog]:
        """Return all audit entries in ascending sequence order for integrity verification."""
        stmt = select(AuditLog).order_by(AuditLog.sequence_num.asc())
        return list((await self._session.scalars(stmt)).all())
