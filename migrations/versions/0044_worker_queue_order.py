"""Index the global queued Worker selection order.

Revision ID: 0044_worker_queue_order
Revises: 0043_task_artifact_attempts
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0044_worker_queue_order"
down_revision = "0043_task_artifact_attempts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Worker claims the oldest task across its executable adapter set. A
    # partial ordered index avoids scanning terminal/running tasks and lets
    # PostgreSQL walk queued tasks in the exact ORDER BY order.
    op.create_index(
        "idx_tasks_queued_global_order",
        "tasks",
        ["created_at", "task_id"],
        unique=False,
        postgresql_include=["tool_id"],
        postgresql_where=sa.text("status = 'queued'"),
    )


def downgrade() -> None:
    op.drop_index("idx_tasks_queued_global_order", table_name="tasks")
