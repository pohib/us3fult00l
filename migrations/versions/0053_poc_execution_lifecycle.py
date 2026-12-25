"""Add typed PoC execution attempts and immutable result/evidence history."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0053_poc_execution_lifecycle"
down_revision = "0052_task_dependencies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "poc_definitions",
        sa.Column("poc_type", sa.String(length=16), nullable=False, server_default="written"),
    )
    op.execute(
        "UPDATE poc_definitions SET poc_type = CASE "
        "WHEN origin = 'generated_diagnostic' THEN 'diagnostic' "
        "WHEN origin = 'generated_exploit' THEN 'exploit' ELSE 'written' END"
    )
    op.create_check_constraint(
        "ck_poc_type", "poc_definitions",
        "poc_type IN ('diagnostic', 'exploit', 'written')",
    )

    op.create_table(
        "poc_execution_attempts",
        sa.Column("attempt_id", sa.String(36), primary_key=True),
        sa.Column("poc_id", sa.String(36), nullable=False),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(24), nullable=True),
        sa.Column("validation_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=True),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("risk_acknowledged", sa.Boolean(), nullable=False),
        sa.Column("acknowledgement_reason", sa.String(2000), nullable=False),
        sa.Column("source_sha256", sa.String(64), nullable=False),
        sa.Column("result_json", postgresql.JSONB(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "engagement_id", "idempotency_key",
            name="uq_poc_execution_engagement_idempotency",
        ),
        sa.UniqueConstraint(
            "attempt_id", "engagement_id",
            name="uq_poc_execution_attempt_engagement",
        ),
        sa.ForeignKeyConstraint(
            ["poc_id", "revision_number"],
            ["poc_revisions.poc_id", "poc_revisions.revision_number"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["validation_id"], ["poc_validation_runs.validation_id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id", "finding_id"],
            ["engagement_findings.engagement_id", "engagement_findings.finding_id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["task_id", "engagement_id"],
            ["tasks.task_id", "tasks.engagement_id"],
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "status IN ('running', 'succeeded', 'failed', 'inconclusive', 'cancelled')",
            name="ck_poc_execution_status",
        ),
        sa.CheckConstraint("risk_acknowledged IS TRUE", name="ck_poc_execution_acknowledged"),
        sa.CheckConstraint(
            "length(trim(acknowledgement_reason)) > 0",
            name="ck_poc_execution_acknowledgement_reason",
        ),
        sa.CheckConstraint(
            "source_sha256 ~ '^[a-f0-9]{64}$'", name="ck_poc_execution_source_sha256"
        ),
        sa.CheckConstraint(
            "(status = 'running' AND finished_at IS NULL) OR "
            "(status <> 'running' AND finished_at IS NOT NULL)",
            name="ck_poc_execution_finish_state",
        ),
    )
    op.create_index(
        "ix_poc_execution_poc_created",
        "poc_execution_attempts",
        ["poc_id", "created_at"],
    )
    op.create_index(
        "ix_poc_execution_engagement_status",
        "poc_execution_attempts",
        ["engagement_id", "status", "created_at"],
    )

    op.create_table(
        "poc_execution_events",
        sa.Column("event_id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("attempt_id", sa.String(36), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("from_status", sa.String(24), nullable=True),
        sa.Column("to_status", sa.String(24), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("payload_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["attempt_id"], ["poc_execution_attempts.attempt_id"], ondelete="RESTRICT"
        ),
    )

    op.create_index(
        "ix_poc_execution_events_attempt",
        "poc_execution_events",
        ["attempt_id", "event_id"],
    )

    op.create_table(
        "poc_execution_evidence",
        sa.Column("attempt_id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("evidence_record_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("attempt_id", "evidence_record_id"),
        sa.ForeignKeyConstraint(
            ["attempt_id", "engagement_id"],
            ["poc_execution_attempts.attempt_id", "poc_execution_attempts.engagement_id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id", "evidence_record_id"],
            ["evidence_records.engagement_id", "evidence_records.record_id"],
            ondelete="RESTRICT",
        ),
    )

    op.execute(
        """
        CREATE FUNCTION prevent_poc_execution_history_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'PoC execution events and evidence links are append-only';
        END;
        $$;
        """
    )
    for table in ("poc_execution_events", "poc_execution_evidence"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION prevent_poc_execution_history_mutation()"
        )


def downgrade() -> None:
    for table in ("poc_execution_events", "poc_execution_evidence"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
    op.execute("DROP FUNCTION IF EXISTS prevent_poc_execution_history_mutation()")
    op.drop_table("poc_execution_evidence")
    op.drop_index("ix_poc_execution_events_attempt", table_name="poc_execution_events")
    op.drop_table("poc_execution_events")
    op.drop_index("ix_poc_execution_engagement_status", table_name="poc_execution_attempts")
    op.drop_index("ix_poc_execution_poc_created", table_name="poc_execution_attempts")
    op.drop_table("poc_execution_attempts")
    op.drop_constraint("ck_poc_type", "poc_definitions", type_="check")
    op.drop_column("poc_definitions", "poc_type")
