"""Add PostgreSQL-backed source response cache."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0055_postgresql_source_cache"
down_revision = "0054_standalone_poc_execution"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_cache",
        sa.Column("cache_key", sa.Text(), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    )
    op.create_index(
        "ix_source_cache_expires_at",
        "source_cache",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_source_cache_expires_at", table_name="source_cache")
    op.drop_table("source_cache")
