"""Add append-only engagement scope policy and decision history.

Revision ID: 0002_scope_policy_audit
Revises: 0001_postgresql
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002_scope_policy_audit"
down_revision = "0001_postgresql"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scope_policies",
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("scope_policy_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.Column("change_reason", sa.String(2000), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("engagement_id", "version"),
        sa.CheckConstraint("version >= 1", name="ck_scope_policies_positive_version"),
    )
    op.create_index(
        "idx_scope_policies_created",
        "scope_policies",
        ["engagement_id", "created_at"],
    )
    op.create_table(
        "scope_decisions",
        sa.Column("decision_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("scope_request_json", postgresql.JSONB(), nullable=False),
        sa.Column("scope_decision_json", postgresql.JSONB(), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "policy_version"],
            ["scope_policies.engagement_id", "scope_policies.version"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
    )
    op.create_index(
        "idx_scope_decisions_engagement_created",
        "scope_decisions",
        ["engagement_id", "created_at"],
    )
    op.create_index("idx_scope_decisions_task", "scope_decisions", ["task_id"])

    op.execute(
        """
        CREATE FUNCTION prevent_scope_history_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Scope policy and decision history is append-only';
        END;
        $$;
        """
    )
    for table in ("scope_policies", "scope_decisions"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only "
            f"BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION prevent_scope_history_mutation()"
        )


def downgrade() -> None:
    for table in ("scope_decisions", "scope_policies"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
    op.execute("DROP FUNCTION IF EXISTS prevent_scope_history_mutation()")
    op.drop_index("idx_scope_decisions_task", table_name="scope_decisions")
    op.drop_index(
        "idx_scope_decisions_engagement_created", table_name="scope_decisions"
    )
    op.drop_table("scope_decisions")
    op.drop_index("idx_scope_policies_created", table_name="scope_policies")
    op.drop_table("scope_policies")
