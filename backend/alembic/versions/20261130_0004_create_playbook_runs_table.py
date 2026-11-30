"""Create playbook_runs table for declarative playbook execution history.

Revision ID: 20261130_0004
Revises: 20261130_0003
Create Date: 2026-11-30 14:30:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261130_0004"
down_revision: str | None = "20261130_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create playbook_runs table, check constraint, and query indexes."""
    op.create_table(
        "playbook_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("playbook_id", sa.String(length=128), nullable=False),
        sa.Column("playbook_name", sa.String(length=255), nullable=False),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "dry_run",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "matched",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column(
            "actions_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "executed_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "executed_by",
            sa.String(length=120),
            server_default=sa.text("'system'"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('success', 'failed', 'simulated', 'skipped')",
            name="playbook_runs_status_valid",
        ),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "idx_playbook_runs_executed_at",
        "playbook_runs",
        [sa.text("executed_at DESC")],
    )
    op.create_index(
        "idx_playbook_runs_playbook_id",
        "playbook_runs",
        ["playbook_id", sa.text("executed_at DESC")],
    )
    op.create_index("idx_playbook_runs_alert_id", "playbook_runs", ["alert_id"])


def downgrade() -> None:
    """Drop playbook_runs indexes and table."""
    op.drop_index("idx_playbook_runs_alert_id", table_name="playbook_runs")
    op.drop_index("idx_playbook_runs_playbook_id", table_name="playbook_runs")
    op.drop_index("idx_playbook_runs_executed_at", table_name="playbook_runs")
    op.drop_table("playbook_runs")
