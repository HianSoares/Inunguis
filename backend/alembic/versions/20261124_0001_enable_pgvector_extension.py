"""Enable pgvector and pgcrypto extensions.

Revision ID: 20261124_0001
Revises:
Create Date: 2026-11-24 14:15:00+00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "20261124_0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Enable required PostgreSQL extensions."""
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")


def downgrade() -> None:
    """Drop vector extension on rollback."""
    op.execute("DROP EXTENSION IF EXISTS vector")
