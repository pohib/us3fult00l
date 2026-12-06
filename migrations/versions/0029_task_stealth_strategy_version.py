"""Preserve Stealth Strategy version provenance on Task snapshots."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0029_task_stealth_strategy_version"
down_revision = "0028_stealth_strategy_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "tasks",
        sa.Column("stealth_strategy_version", sa.Integer(), nullable=False, server_default="1"),
    )
    op.create_check_constraint(
        "ck_task_stealth_strategy_version_positive",
        "tasks",
        "stealth_strategy_version >= 1",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_task_stealth_strategy_version_positive", "tasks", type_="check"
    )
    op.drop_column("tasks", "stealth_strategy_version")
