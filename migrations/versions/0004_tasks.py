"""Create persistent Task Manager records and append-only task events.

Revision ID: 0004_tasks
Revises: 0003_engagement_profiles
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_tasks"
down_revision = "0003_engagement_profiles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_scope_decisions_engagement_decision",
        "scope_decisions",
        ["engagement_id", "decision_id"],
    )
    op.create_table(
        "tasks",
        sa.Column("task_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("task_type", sa.String(64), nullable=False),
        sa.Column("target", sa.String(2048), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("tool_id", sa.String(128), nullable=False),
        sa.Column("operating_mode", sa.String(16), nullable=False),
        sa.Column("execution_impact_profile", sa.String(16), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("scope_decision_id", sa.String(36), nullable=True),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("input_json", postgresql.JSONB(), nullable=False),
        sa.Column("result_json", postgresql.JSONB(), nullable=True),
        sa.Column("error_text", sa.Text(), nullable=True),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("approval_required", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id", "scope_decision_id"],
            ["scope_decisions.engagement_id", "scope_decisions.decision_id"],
            ondelete="RESTRICT",
            name="fk_tasks_scope_decision_engagement",
        ),
        sa.UniqueConstraint(
            "engagement_id", "idempotency_key", name="uq_tasks_engagement_idempotency"
        ),
        sa.CheckConstraint("attempt >= 0", name="ck_tasks_attempt_nonnegative"),
        sa.CheckConstraint("max_attempts >= 1", name="ck_tasks_max_attempts_positive"),
    )
    op.create_index(
        "idx_tasks_engagement_status_created",
        "tasks",
        ["engagement_id", "status", "created_at"],
    )
    op.create_index("idx_tasks_scope_decision", "tasks", ["scope_decision_id"])
    op.create_table(
        "task_events",
        sa.Column("event_id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("from_status", sa.String(32), nullable=True),
        sa.Column("to_status", sa.String(32), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("payload_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["task_id"], ["tasks.task_id"], ondelete="RESTRICT"),
    )
    op.create_index("idx_task_events_task_created", "task_events", ["task_id", "created_at"])
    op.execute(
        """
        CREATE FUNCTION prevent_task_event_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Task event history is append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER task_events_append_only "
        "BEFORE UPDATE OR DELETE ON task_events "
        "FOR EACH ROW EXECUTE FUNCTION prevent_task_event_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS task_events_append_only ON task_events")
    op.execute("DROP FUNCTION IF EXISTS prevent_task_event_mutation()")
    op.drop_index("idx_task_events_task_created", table_name="task_events")
    op.drop_table("task_events")
    op.drop_index("idx_tasks_scope_decision", table_name="tasks")
    op.drop_index("idx_tasks_engagement_status_created", table_name="tasks")
    op.drop_table("tasks")
    op.drop_constraint(
        "uq_scope_decisions_engagement_decision", "scope_decisions", type_="unique"
    )
