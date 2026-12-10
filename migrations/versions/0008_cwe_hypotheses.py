"""Add engagement-scoped CWE hypotheses and immutable lifecycle events.

Revision ID: 0008_cwe_hypotheses
Revises: 0007_engagement_findings
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008_cwe_hypotheses"
down_revision = "0007_engagement_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cwe_hypotheses",
        sa.Column("hypothesis_id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(24), nullable=False),
        sa.Column("cwe_id", sa.String(16), nullable=False),
        sa.Column("cwe_name", sa.String(256), nullable=False),
        sa.Column("cwe_list_version", sa.String(32), nullable=True),
        sa.Column("mapping_source", sa.String(24), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("confidence", sa.String(16), nullable=False, server_default="low"),
        sa.Column("status", sa.String(24), nullable=False, server_default="proposed"),
        sa.Column("evidence_refs_json", postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("missing_evidence_json", postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("validation_guidance_json", postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "finding_id"],
            ["engagement_findings.engagement_id", "engagement_findings.finding_id"],
            ondelete="RESTRICT",
            name="fk_cwe_hypotheses_engagement_finding",
        ),
        sa.PrimaryKeyConstraint("hypothesis_id"),
        sa.UniqueConstraint(
            "engagement_id", "finding_id", "cwe_id",
            name="uq_cwe_hypotheses_finding_cwe",
        ),
        sa.CheckConstraint("cwe_id ~ '^CWE-[0-9]+$'", name="ck_cwe_hypotheses_id"),
        sa.CheckConstraint(
            "mapping_source IN ('scanner', 'deterministic', 'manual')",
            name="ck_cwe_hypotheses_source",
        ),
        sa.CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="ck_cwe_hypotheses_confidence",
        ),
        sa.CheckConstraint(
            "status IN ('proposed', 'needs_evidence', 'validated', 'rejected', 'superseded')",
            name="ck_cwe_hypotheses_status",
        ),
        sa.CheckConstraint("length(rationale) BETWEEN 1 AND 4000",
                           name="ck_cwe_hypotheses_rationale"),
    )
    op.create_index(
        "idx_cwe_hypotheses_engagement_status",
        "cwe_hypotheses", ["engagement_id", "status", "updated_at"],
    )
    op.create_table(
        "cwe_hypothesis_events",
        sa.Column("event_id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("hypothesis_id", sa.String(36), nullable=False),
        sa.Column("from_status", sa.String(24), nullable=True),
        sa.Column("to_status", sa.String(24), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["hypothesis_id"], ["cwe_hypotheses.hypothesis_id"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "to_status IN ('proposed', 'needs_evidence', 'validated', 'rejected', 'superseded')",
            name="ck_cwe_hypothesis_events_to_status",
        ),
        sa.CheckConstraint(
            "from_status IS NULL OR from_status IN "
            "('proposed', 'needs_evidence', 'validated', 'rejected', 'superseded')",
            name="ck_cwe_hypothesis_events_from_status",
        ),
    )
    op.create_index(
        "idx_cwe_hypothesis_events_hypothesis",
        "cwe_hypothesis_events", ["hypothesis_id", "event_id"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_cwe_hypothesis_event_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'CWE hypothesis events are append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER cwe_hypothesis_events_append_only "
        "BEFORE UPDATE OR DELETE ON cwe_hypothesis_events "
        "FOR EACH ROW EXECUTE FUNCTION prevent_cwe_hypothesis_event_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS cwe_hypothesis_events_append_only "
        "ON cwe_hypothesis_events"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_cwe_hypothesis_event_mutation()")
    op.drop_index("idx_cwe_hypothesis_events_hypothesis", table_name="cwe_hypothesis_events")
    op.drop_table("cwe_hypothesis_events")
    op.drop_index("idx_cwe_hypotheses_engagement_status", table_name="cwe_hypotheses")
    op.drop_table("cwe_hypotheses")
