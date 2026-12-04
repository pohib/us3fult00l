"""Remove the hard task retry cap.

Revision ID: 0008_remove_task_retry_cap
Revises: 0007_engagement_findings
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0008_remove_task_retry_cap"
down_revision = "0007_engagement_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_tasks_max_attempts_positive", "tasks", type_="check")
    op.drop_column("tasks", "max_attempts")


def downgrade() -> None:
    op.add_column(
        "tasks",
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="1"),
    )
    op.create_check_constraint(
        "ck_tasks_max_attempts_positive", "tasks", "max_attempts >= 1"
    )
