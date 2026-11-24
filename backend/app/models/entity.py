"""Entity and AlertEntity ORM models for asset criticality and cross-tool pivoting."""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.enums import CriticalityTier


class Entity(Base):
    """Canonical asset, account, or indicator extracted from alerts."""

    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("entity_type", "entity_value", name="uq_entities_type_value"),
        CheckConstraint(
            "entity_type IN ('ip', 'hostname', 'user', 'hash_sha256', "
            "'hash_md5', 'domain', 'url', 'process')",
            name="entity_type_valid",
        ),
        CheckConstraint(
            "criticality_tier IN ('tier_0', 'tier_1', 'tier_2', 'tier_3', 'unknown')",
            name="criticality_tier_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_value: Mapped[str] = mapped_column(String(512), nullable=False)
    criticality_tier: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=CriticalityTier.UNKNOWN.value,
        server_default=text("'unknown'"),
    )
    is_correlatable: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    extra_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata",
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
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


class AlertEntity(Base):
    """Many-to-many association between alerts and entities with role context."""

    __tablename__ = "alert_entities"

    alert_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("alerts.id", ondelete="CASCADE"),
        primary_key=True,
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("entities.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role: Mapped[str] = mapped_column(
        String(32),
        primary_key=True,
        default="observed",
        server_default=text("'observed'"),
    )
