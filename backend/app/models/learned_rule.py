"""Learned rules ORM model for Layer 1 deterministic expected-behavior routing."""

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    SmallInteger,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.enums import LearnedRuleStatus


class LearnedRule(Base):
    """Deterministic fingerprint rule with mandatory TTL and spike thresholds."""

    __tablename__ = "learned_rules"
    __table_args__ = (
        CheckConstraint(
            "source_tool IN ('qradar', 'trend_vision_one', 'wazuh')",
            name="source_tool_valid",
        ),
        CheckConstraint(
            "default_classification IN ('benign_expected', 'false_positive')",
            name="default_classification_valid",
        ),
        CheckConstraint(
            "status IN ('pending_approval', 'active', 'expired', 'revoked')",
            name="status_valid",
        ),
        CheckConstraint("ttl_days IN (30, 60, 90)", name="ttl_days_allowed"),
        CheckConstraint("baseline_count_per_hour >= 1", name="baseline_min"),
        CheckConstraint("spike_multiplier >= 1.50", name="spike_multiplier_min"),
        CheckConstraint("spike_min_absolute >= 5", name="spike_abs_min"),
        Index(
            "idx_learned_rules_fingerprint_status",
            "fingerprint_hash",
            "status",
        ),
        Index(
            "idx_learned_rules_expires_at",
            "expires_at",
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    fingerprint_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    source_tool: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    pattern_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    default_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    justification_template: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=LearnedRuleStatus.PENDING_APPROVAL.value,
        server_default=text("'pending_approval'"),
    )
    ttl_days: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    baseline_count_per_hour: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=5,
        server_default=text("5"),
    )
    spike_multiplier: Mapped[Decimal] = mapped_column(
        Numeric(4, 2),
        nullable=False,
        default=Decimal("3.00"),
        server_default=text("3.00"),
    )
    spike_min_absolute: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=15,
        server_default=text("15"),
    )
    hit_count: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    spike_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=False,
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=UTC),
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=UTC),
        server_default=func.now(),
    )
