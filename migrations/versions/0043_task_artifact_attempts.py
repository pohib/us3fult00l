"""Bind immutable Task artifacts to the Worker attempt that produced them."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0043_task_artifact_attempts"
down_revision = "0042_access_context_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Historical artifacts have no trustworthy attempt association. Keep them
    # explicitly unknown (NULL) rather than guessing from the Task's latest attempt.
    op.add_column(
        "task_artifacts",
        sa.Column("attempt", sa.Integer(), nullable=True),
    )
    op.create_check_constraint(
        "ck_task_artifacts_attempt_nonnegative",
        "task_artifacts",
        "attempt IS NULL OR attempt >= 0",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_task_artifacts_attempt_nonnegative",
        "task_artifacts",
        type_="check",
    )
    op.drop_column("task_artifacts", "attempt")
