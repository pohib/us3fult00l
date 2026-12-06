"""Append-only operator review events for Core Task artifacts."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0023_core_task_artifact_reviews"
down_revision = "0022_core_operation_plans"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "core_task_artifact_reviews",
        sa.Column("review_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("plan_id", sa.String(length=36), nullable=False),
        sa.Column("task_id", sa.String(length=36), nullable=False),
        sa.Column("artifact_id", sa.String(length=36), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("evidence_category", sa.String(length=128), nullable=True),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=256), nullable=False),
        sa.Column("rationale", sa.String(length=4000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["plan_id"], ["core_operation_plans.plan_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["task_id"], ["tasks.task_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id"], ["task_artifacts.artifact_id"], ondelete="CASCADE"
        ),
        sa.CheckConstraint(
            "decision IN ('accepted', 'rejected')",
            name="ck_core_task_artifact_review_decision",
        ),
        sa.CheckConstraint(
            "(decision = 'accepted' AND evidence_category IS NOT NULL) OR "
            "(decision = 'rejected' AND evidence_category IS NULL)",
            name="ck_core_task_artifact_review_category",
        ),
        sa.CheckConstraint(
            "length(artifact_sha256) = 64",
            name="ck_core_task_artifact_review_sha256",
        ),
    )
    op.create_index(
        "ix_core_task_artifact_reviews_plan",
        "core_task_artifact_reviews",
        ["engagement_id", "plan_id", "created_at", "review_id"],
    )
    op.create_index(
        "ix_core_task_artifact_reviews_artifact",
        "core_task_artifact_reviews",
        ["artifact_id", "created_at", "review_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_core_task_artifact_reviews_artifact", table_name="core_task_artifact_reviews")
    op.drop_index("ix_core_task_artifact_reviews_plan", table_name="core_task_artifact_reviews")
    op.drop_table("core_task_artifact_reviews")
