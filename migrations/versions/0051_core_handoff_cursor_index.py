"""Index the stable Core handoff history cursor.

Revision ID: 0051_core_handoff_cursor_index
Revises: 0050_discovery_snapshots
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0051_core_handoff_cursor_index"
down_revision = "0050_discovery_snapshots"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_core_operation_handoffs_engagement_cursor",
        "core_operation_handoffs",
        ["engagement_id", sa.text("created_at DESC"), sa.text("handoff_id DESC")],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_core_operation_handoffs_engagement_cursor",
        table_name="core_operation_handoffs",
    )
