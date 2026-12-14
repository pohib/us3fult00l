"""Add operator-controlled Task priority to Worker scheduling.

Revision ID: 0045_task_priority
Revises: 0044_worker_queue_order
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0045_task_priority"
down_revision = "0044_worker_queue_order"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "tasks",
        sa.Column("priority", sa.Integer(), nullable=False, server_default="50"),
    )
    op.create_check_constraint(
        "ck_tasks_priority_range",
        "tasks",
        "priority >= 0 AND priority <= 100",
    )
    op.execute("DROP INDEX idx_tasks_queued_global_order")
    op.execute(
        "CREATE INDEX idx_tasks_queued_priority_order "
        "ON tasks (priority DESC, created_at, task_id) INCLUDE (tool_id) "
        "WHERE status = 'queued'"
    )


def downgrade() -> None:
    op.execute("DROP INDEX idx_tasks_queued_priority_order")
    op.execute(
        "CREATE INDEX idx_tasks_queued_global_order "
        "ON tasks (created_at, task_id) INCLUDE (tool_id) "
        "WHERE status = 'queued'"
    )
    op.drop_constraint("ck_tasks_priority_range", "tasks", type_="check")
    op.drop_column("tasks", "priority")
