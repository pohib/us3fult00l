"""Add immutable PoC identities, source revisions and validation history."""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0031_poc_engine"
down_revision = "0030_campaign_lifecycle_entry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "poc_definitions",
        sa.Column("poc_id", sa.String(36), primary_key=True),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("origin", sa.String(32), nullable=False),
        sa.Column("language", sa.String(64), nullable=False),
        sa.Column("runtime", sa.String(128), nullable=True),
        sa.Column("engagement_id", sa.String(36), nullable=True),
        sa.Column("finding_id", sa.String(24), nullable=True),
        sa.Column("cve_ids_json", postgresql.JSONB(), nullable=False),
        sa.Column("cwe_ids_json", postgresql.JSONB(), nullable=False),
        sa.Column("current_revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id", "finding_id"],
            ["engagement_findings.engagement_id", "engagement_findings.finding_id"],
            ondelete="RESTRICT", name="fk_poc_finding_engagement",
        ),
        sa.CheckConstraint(
            "origin IN ('user_authored', 'imported', 'generated_diagnostic', 'generated_exploit')",
            name="ck_poc_origin",
        ),
        sa.CheckConstraint("current_revision >= 1", name="ck_poc_current_revision"),
        sa.CheckConstraint(
            "finding_id IS NULL OR engagement_id IS NOT NULL",
            name="ck_poc_finding_requires_engagement",
        ),
    )
    op.create_index(
        "ix_poc_definitions_engagement_updated", "poc_definitions",
        ["engagement_id", "updated_at"],
    )
    op.create_index(
        "ix_poc_definitions_finding", "poc_definitions", ["engagement_id", "finding_id"]
    )
    op.create_table(
        "poc_revisions",
        sa.Column("revision_id", sa.String(36), primary_key=True),
        sa.Column("poc_id", sa.String(36), nullable=False),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("parent_revision_number", sa.Integer(), nullable=True),
        sa.Column("source_code", sa.Text(), nullable=False),
        sa.Column("source_sha256", sa.String(64), nullable=False),
        sa.Column("author", sa.String(256), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("source_reference_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["poc_id"], ["poc_definitions.poc_id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["poc_id", "parent_revision_number"],
            ["poc_revisions.poc_id", "poc_revisions.revision_number"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("poc_id", "revision_number", name="uq_poc_revision_number"),
        sa.CheckConstraint("revision_number >= 1", name="ck_poc_revision_positive"),
        sa.CheckConstraint(
            "parent_revision_number IS NULL OR parent_revision_number < revision_number",
            name="ck_poc_revision_parent",
        ),
        sa.CheckConstraint("length(source_sha256) = 64", name="ck_poc_revision_sha256"),
    )
    op.create_index(
        "ix_poc_revisions_created", "poc_revisions", ["poc_id", "revision_number"]
    )
    op.create_table(
        "poc_validation_runs",
        sa.Column("validation_id", sa.String(36), primary_key=True),
        sa.Column("poc_id", sa.String(36), nullable=False),
        sa.Column("revision_number", sa.Integer(), nullable=False),
        sa.Column("result_json", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["poc_id", "revision_number"],
            ["poc_revisions.poc_id", "poc_revisions.revision_number"],
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_poc_validation_created", "poc_validation_runs", ["poc_id", "created_at"]
    )
    op.execute(
        """
        CREATE FUNCTION prevent_poc_history_mutation() RETURNS trigger
        LANGUAGE plpgsql AS 'BEGIN
            RAISE EXCEPTION ''PoC revisions and validation runs are append-only'';
        END;';
        """
    )
    for table in ("poc_revisions", "poc_validation_runs"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION prevent_poc_history_mutation()"
        )


def downgrade() -> None:
    for table in ("poc_revisions", "poc_validation_runs"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
    op.execute("DROP FUNCTION IF EXISTS prevent_poc_history_mutation()")
    op.drop_index("ix_poc_validation_created", table_name="poc_validation_runs")
    op.drop_table("poc_validation_runs")
    op.drop_index("ix_poc_revisions_created", table_name="poc_revisions")
    op.drop_table("poc_revisions")
    op.drop_index("ix_poc_definitions_finding", table_name="poc_definitions")
    op.drop_index("ix_poc_definitions_engagement_updated", table_name="poc_definitions")
    op.drop_table("poc_definitions")
