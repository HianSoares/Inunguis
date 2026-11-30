"""ORM model storing declarative playbook execution runs and dry-run simulations."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class PlaybookRun(Base):
    """Auditable execution or dry-run simulation record for declarative playbooks."""

    __tablename__ = "playbook_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('success', 'failed', 'simulated', 'skipped')",
            name="playbook_runs_status_valid",
        ),
        Index("idx_playbook_runs_executed_at", text("executed_at DESC")),
        Index("idx_playbook_runs_playbook_id", "playbook_id", text("executed_at DESC")),
        Index("idx_playbook_runs_alert_id", "alert_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    playbook_id: Mapped[str] = mapped_column(String(128), nullable=False)
    playbook_name: Mapped[str] = mapped_column(String(255), nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("alerts.id", ondelete="SET NULL"),
        nullable=True,
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="SET NULL"),
        nullable=True,
    )
    dry_run: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    matched: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    actions_summary: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=UTC),
        server_default=func.now(),
    )
    executed_by: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
        default="system",
        server_default=text("'system'"),
    )
