"""Persist Core plan-to-Task handoffs and source feedback lineage.

Revision ID: 0048_core_operation_handoffs
Revises: 0047_engagement_active_stage
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0048_core_operation_handoffs"
down_revision = "0047_engagement_active_stage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "core_operation_handoffs",
        sa.Column("handoff_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("plan_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_task_id", sa.String(36), nullable=True),
        sa.Column("source_attempt", sa.Integer(), nullable=True),
        sa.Column("source_candidate_key", sa.String(128), nullable=True),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["plan_id"], ["core_operation_plans.plan_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["task_id"], ["tasks.task_id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "engagement_id", "idempotency_key",
            name="uq_core_operation_handoff_idempotency",
        ),
        sa.UniqueConstraint(
            "engagement_id", "plan_id", name="uq_core_operation_handoff_plan"
        ),
        sa.CheckConstraint(
            "(source_task_id IS NULL AND source_attempt IS NULL "
            "AND source_candidate_key IS NULL) OR "
            "(source_task_id IS NOT NULL AND source_attempt > 0 "
            "AND source_candidate_key IS NOT NULL)",
            name="ck_core_operation_handoff_source_lineage",
        ),
    )
    op.create_index(
        "ix_core_operation_handoffs_engagement_created",
        "core_operation_handoffs", ["engagement_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_core_operation_handoffs_engagement_created",
        table_name="core_operation_handoffs",
    )
    op.drop_table("core_operation_handoffs")
