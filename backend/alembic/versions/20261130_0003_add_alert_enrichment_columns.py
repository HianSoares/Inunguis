"""Add enrichment_bonus_score and enrichment_context columns to alerts table.

Revision ID: 20261130_0003
Revises: 20261124_0002
Create Date: 2026-11-30 13:45:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261130_0003"
down_revision: str | None = "20261124_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add Threat Intel / AD enrichment bonus score and JSONB context columns."""
    op.add_column(
        "alerts",
        sa.Column(
            "enrichment_bonus_score",
            sa.SmallInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
    )
    op.add_column(
        "alerts",
        sa.Column(
            "enrichment_context",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    """Remove Threat Intel / AD enrichment columns from alerts table."""
    op.drop_column("alerts", "enrichment_context")
    op.drop_column("alerts", "enrichment_bonus_score")
