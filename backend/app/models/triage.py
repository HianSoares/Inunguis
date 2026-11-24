"""TriageHistory ORM model recording analyst decisions and justifications."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, func, text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class TriageHistory(Base):
    """Analyst decision audit record feeding Layer 1, Layer 2, and tuning reports."""

    __tablename__ = "triage_history"
    __table_args__ = (
        CheckConstraint(
            "action IN ('claim', 'close', 'reopen', 'escalate')",
            name="action_valid",
        ),
        CheckConstraint(
            "(classification IS NULL) OR "
            "(classification IN ('true_positive', 'benign_expected', "
            "'false_positive', 'inconclusive'))",
            name="classification_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=False,
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="SET NULL"),
        nullable=True,
    )
    analyst_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    classification: Mapped[str | None] = mapped_column(String(32), nullable=True)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    previous_queue: Mapped[str] = mapped_column(String(32), nullable=False)
    new_queue: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=UTC),
        server_default=func.now(),
    )
