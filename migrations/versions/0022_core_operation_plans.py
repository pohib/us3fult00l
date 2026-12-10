"""Persist immutable Core operation planning snapshots."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0022_core_operation_plans"
down_revision = "0021_evidence_gap_review_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "core_operation_plans",
        sa.Column("plan_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("operation_id", sa.String(length=128), nullable=False),
        sa.Column("entry_point", sa.String(length=128), nullable=False),
        sa.Column("request_json", postgresql.JSONB(), nullable=False),
        sa.Column("plan_json", postgresql.JSONB(), nullable=False),
        sa.Column("plan_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.CheckConstraint(
            "length(plan_sha256) = 64", name="ck_core_operation_plan_sha256"
        ),
    )
    op.create_index(
        "ix_core_operation_plans_engagement_created",
        "core_operation_plans",
        ["engagement_id", "created_at", "plan_id"],
    )
    op.create_index(
        "ix_core_operation_plans_operation",
        "core_operation_plans",
        ["engagement_id", "operation_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_core_operation_plans_operation", table_name="core_operation_plans"
    )
    op.drop_index(
        "ix_core_operation_plans_engagement_created",
        table_name="core_operation_plans",
    )
    op.drop_table("core_operation_plans")
