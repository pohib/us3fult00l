"""Add worker leases and immutable task artifacts.

Revision ID: 0005_worker_artifacts
Revises: 0004_tasks
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005_worker_artifacts"
down_revision = "0004_tasks"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tasks", sa.Column("worker_id", sa.String(128), nullable=True))
    op.add_column(
        "tasks", sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "tasks", sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_unique_constraint(
        "uq_tasks_task_engagement", "tasks", ["task_id", "engagement_id"]
    )
    op.create_index(
        "idx_tasks_status_lease",
        "tasks",
        ["status", "lease_expires_at"],
        postgresql_where=sa.text("lease_expires_at IS NOT NULL"),
    )
    op.create_table(
        "task_artifacts",
        sa.Column("artifact_id", sa.String(36), primary_key=True),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("media_type", sa.String(128), nullable=False),
        sa.Column("content", postgresql.BYTEA(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.ForeignKeyConstraint(
            ["task_id", "engagement_id"],
            ["tasks.task_id", "tasks.engagement_id"],
            ondelete="RESTRICT",
            name="fk_task_artifacts_task_engagement",
        ),
        sa.CheckConstraint("size_bytes >= 0 AND size_bytes <= 64000000",
                           name="ck_task_artifacts_size"),
        sa.CheckConstraint("length(sha256) = 64", name="ck_task_artifacts_sha256"),
    )
    op.create_index("idx_task_artifacts_task", "task_artifacts", ["task_id", "created_at"])
    op.execute(
        """
        CREATE FUNCTION prevent_task_artifact_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'task artifacts are immutable';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_task_artifacts_immutable
        BEFORE UPDATE OR DELETE ON task_artifacts
        FOR EACH ROW EXECUTE FUNCTION prevent_task_artifact_mutation()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_task_artifacts_immutable ON task_artifacts")
    op.execute("DROP FUNCTION IF EXISTS prevent_task_artifact_mutation()")
    op.drop_table("task_artifacts")
    op.drop_index("idx_tasks_status_lease", table_name="tasks")
    op.drop_constraint("uq_tasks_task_engagement", "tasks", type_="unique")
    op.drop_column("tasks", "heartbeat_at")
    op.drop_column("tasks", "lease_expires_at")
    op.drop_column("tasks", "worker_id")
