"""Persist same-Engagement Task prerequisite edges.

Revision ID: 0052_task_dependencies
Revises: 0051_core_handoff_cursor_index
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0052_task_dependencies"
down_revision = "0051_core_handoff_cursor_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "task_dependencies",
        sa.Column("task_id", sa.String(length=36), nullable=False),
        sa.Column("depends_on_task_id", sa.String(length=36), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("task_id <> depends_on_task_id", name="ck_task_dependencies_not_self"),
        sa.ForeignKeyConstraint(["task_id"], ["tasks.task_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["depends_on_task_id"], ["tasks.task_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("task_id", "depends_on_task_id"),
    )
    op.create_index(
        "ix_task_dependencies_prerequisite",
        "task_dependencies",
        ["depends_on_task_id", "task_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_task_dependencies_prerequisite", table_name="task_dependencies")
    op.drop_table("task_dependencies")
