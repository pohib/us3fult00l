"""Add engagement-scoped finding registry and lifecycle state.

Revision ID: 0007_engagement_findings
Revises: 0006_assets
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007_engagement_findings"
down_revision = "0006_assets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_reports_id_engagement", "reports", ["id", "engagement_id"]
    )
    op.create_table(
        "engagement_findings",
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(24), nullable=False),
        sa.Column("finding_json", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="new"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("last_report_id", sa.BigInteger(), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["last_report_id", "engagement_id"],
            ["reports.id", "reports.engagement_id"],
            ondelete="RESTRICT",
            name="fk_engagement_findings_report_engagement",
        ),
        sa.PrimaryKeyConstraint("engagement_id", "finding_id"),
        sa.CheckConstraint(
            "status IN ('new', 'confirmed', 'false_positive', 'accepted', 'fixed')",
            name="ck_engagement_findings_status",
        ),
        sa.CheckConstraint(
            "occurrence_count >= 1", name="ck_engagement_findings_occurrences"
        ),
        sa.CheckConstraint("length(finding_id) = 24", name="ck_engagement_findings_id"),
    )
    op.create_index(
        "idx_engagement_findings_status_seen",
        "engagement_findings",
        ["engagement_id", "status", "last_seen"],
    )
    op.create_table(
        "finding_events",
        sa.Column("event_id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("finding_id", sa.String(24), nullable=False),
        sa.Column("from_status", sa.String(24), nullable=True),
        sa.Column("to_status", sa.String(24), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "finding_id"],
            ["engagement_findings.engagement_id", "engagement_findings.finding_id"],
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "to_status IN ('new', 'confirmed', 'false_positive', 'accepted', 'fixed')",
            name="ck_finding_events_to_status",
        ),
        sa.CheckConstraint(
            "from_status IS NULL OR from_status IN "
            "('new', 'confirmed', 'false_positive', 'accepted', 'fixed')",
            name="ck_finding_events_from_status",
        ),
    )
    op.create_index(
        "idx_finding_events_engagement_created",
        "finding_events",
        ["engagement_id", "created_at"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_finding_event_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $
        BEGIN
            RAISE EXCEPTION 'Finding events are append-only';
        END;
        $;
        """
    )
    op.execute(
        "CREATE TRIGGER finding_events_append_only "
        "BEFORE UPDATE OR DELETE ON finding_events "
        "FOR EACH ROW EXECUTE FUNCTION prevent_finding_event_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS finding_events_append_only ON finding_events")
    op.execute("DROP FUNCTION IF EXISTS prevent_finding_event_mutation()")
    op.drop_index("idx_finding_events_engagement_created", table_name="finding_events")
    op.drop_table("finding_events")
    op.drop_index(
        "idx_engagement_findings_status_seen", table_name="engagement_findings"
    )
    op.drop_table("engagement_findings")
    op.drop_constraint(
        "uq_reports_id_engagement", "reports", type_="unique"
    )
