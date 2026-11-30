"""Alert ORM model normalized from QRadar, Trend Vision One, and Wazuh."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.enums import AlertStatus, QueueType


class Alert(Base):
    """Unified normalized security alert."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "source_tool",
            "external_alert_id",
            name="uq_alerts_source_external_id",
        ),
        CheckConstraint(
            "source_tool IN ('qradar', 'trend_vision_one', 'wazuh')",
            name="source_tool_valid",
        ),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="severity_valid",
        ),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score_range"),
        CheckConstraint(
            "queue_type IN ('triage', 'expected_baseline')",
            name="queue_type_valid",
        ),
        CheckConstraint(
            "status IN ('open', 'in_progress', 'closed', 'reopened')",
            name="status_valid",
        ),
        Index(
            "idx_alerts_inbox",
            "queue_type",
            "status",
            text("risk_score DESC"),
            text("event_timestamp DESC"),
        ),
        Index(
            "idx_alerts_fingerprint",
            "fingerprint_hash",
            text("event_timestamp DESC"),
        ),
        Index("idx_alerts_mitre_gin", "mitre_tactics", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    source_tool: Mapped[str] = mapped_column(String(32), nullable=False)
    external_alert_id: Mapped[str] = mapped_column(String(255), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    base_severity_score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    asset_criticality_score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    correlation_bonus_score: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    historical_factor_score: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    enrichment_bonus_score: Mapped[int] = mapped_column(
        SmallInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    risk_score: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    queue_type: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=QueueType.TRIAGE.value,
        server_default=text("'triage'"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=AlertStatus.OPEN.value,
        server_default=text("'open'"),
    )
    spike_detected: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )
    matched_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("learned_rules.id"),
        nullable=True,
    )
    mitre_tactics: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    mitre_techniques: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
        server_default=text("'[]'::jsonb"),
    )
    normalized_ocsf: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    enrichment_context: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=UTC),
        server_default=func.now(),
    )
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
