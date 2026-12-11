"""Persist immutable, engagement-scoped evidence records."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0037_evidence_records"
down_revision = "0036_dns_srv_relationships"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_task_artifacts_artifact_task_engagement",
        "task_artifacts",
        ["artifact_id", "task_id", "engagement_id"],
    )
    op.create_table(
        "evidence_records",
        sa.Column("record_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("subject_kind", sa.String(32), nullable=False),
        sa.Column("subject_id", sa.String(128), nullable=False),
        sa.Column("evidence_kind", sa.String(32), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("source_version", sa.String(128), nullable=True),
        sa.Column("task_id", sa.String(36), nullable=True),
        sa.Column("source_ref", sa.String(512), nullable=True),
        sa.Column("artifact_id", sa.String(36), nullable=True),
        sa.Column("artifact_sha256", sa.String(64), nullable=True),
        sa.Column("artifact_size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("context_json", postgresql.JSONB(), nullable=False),
        sa.Column("supersedes_id", sa.String(36), nullable=True),
        sa.UniqueConstraint(
            "engagement_id", "record_id", name="uq_evidence_records_engagement_record"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["task_id", "engagement_id"],
            ["tasks.task_id", "tasks.engagement_id"],
            ondelete="RESTRICT",
            name="fk_evidence_records_task_engagement",
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id", "task_id", "engagement_id"],
            ["task_artifacts.artifact_id", "task_artifacts.task_id",
             "task_artifacts.engagement_id"],
            ondelete="RESTRICT",
            name="fk_evidence_records_artifact_task_engagement",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id", "supersedes_id"],
            ["evidence_records.engagement_id", "evidence_records.record_id"],
            ondelete="RESTRICT",
            name="fk_evidence_records_supersedes",
        ),
        sa.CheckConstraint(
            "subject_kind IN ('asset', 'relationship', 'finding', 'path_claim')",
            name="ck_evidence_records_subject_kind",
        ),
        sa.CheckConstraint(
            "evidence_kind IN ('observation', 'validation', 'contradiction', 'review')",
            name="ck_evidence_records_kind",
        ),
        sa.CheckConstraint(
            "outcome IN ('observed', 'validated', 'contradicted', 'inconclusive')",
            name="ck_evidence_records_outcome",
        ),
        sa.CheckConstraint(
            "(artifact_id IS NULL AND artifact_sha256 IS NULL "
            "AND artifact_size_bytes IS NULL) OR "
            "(artifact_id IS NOT NULL AND artifact_sha256 IS NOT NULL "
            "AND artifact_size_bytes IS NOT NULL AND task_id IS NOT NULL)",
            name="ck_evidence_records_artifact_reference",
        ),
        sa.CheckConstraint(
            "artifact_sha256 IS NULL OR artifact_sha256 ~ '^[a-f0-9]{64}$'",
            name="ck_evidence_records_artifact_sha256",
        ),
        sa.CheckConstraint(
            "artifact_size_bytes IS NULL OR "
            "(artifact_size_bytes >= 0 AND artifact_size_bytes <= 64000000)",
            name="ck_evidence_records_artifact_size",
        ),
        sa.CheckConstraint(
            "supersedes_id IS NULL OR supersedes_id <> record_id",
            name="ck_evidence_records_no_self_supersede",
        ),
    )
    op.create_index(
        "ix_evidence_records_subject",
        "evidence_records",
        ["engagement_id", "subject_kind", "subject_id", "recorded_at", "record_id"],
    )
    op.create_index(
        "ix_evidence_records_artifact",
        "evidence_records",
        ["engagement_id", "artifact_id"],
        postgresql_where=sa.text("artifact_id IS NOT NULL"),
    )
    op.execute(
        """
        CREATE FUNCTION prevent_evidence_record_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Evidence Records are append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER evidence_records_append_only "
        "BEFORE UPDATE OR DELETE ON evidence_records "
        "FOR EACH ROW EXECUTE FUNCTION prevent_evidence_record_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS evidence_records_append_only ON evidence_records"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_evidence_record_mutation()")
    op.drop_index("ix_evidence_records_artifact", table_name="evidence_records")
    op.drop_index("ix_evidence_records_subject", table_name="evidence_records")
    op.drop_table("evidence_records")
    op.drop_constraint(
        "uq_task_artifacts_artifact_task_engagement", "task_artifacts", type_="unique"
    )
