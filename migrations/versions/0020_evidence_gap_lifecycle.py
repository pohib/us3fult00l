"""Persist engagement-wide evidence gap state and append-only events."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0020_evidence_gap_lifecycle"
down_revision = "0019_k8s_assessment_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "engagement_evidence_gaps",
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("gap_id", sa.String(length=64), nullable=False),
        sa.Column("domain", sa.String(length=64), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("source_ref", sa.String(length=512), nullable=False),
        sa.Column("gap_type", sa.String(length=128), nullable=False),
        sa.Column("subject_refs_json", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("required_evidence_json", postgresql.JSONB(), nullable=False),
        sa.Column("conditions_json", postgresql.JSONB(), nullable=False),
        sa.Column("provenance_json", postgresql.JSONB(), nullable=False),
        sa.Column("confirmation_status", sa.String(length=32), nullable=False),
        sa.Column("latest_source_record_type", sa.String(length=64), nullable=False),
        sa.Column("latest_source_record_id", sa.String(length=128), nullable=False),
        sa.Column("latest_source_record_sha256", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("updated_by", sa.String(length=256), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("engagement_id", "gap_id"),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.CheckConstraint(
            "status IN ('unresolved', 'in_progress', 'resolved', 'inconclusive')",
            name="ck_engagement_evidence_gap_status",
        ),
        sa.CheckConstraint(
            "confirmation_status = 'not_confirmed'",
            name="ck_engagement_evidence_gap_confirmation",
        ),
        sa.CheckConstraint(
            "length(latest_source_record_sha256) = 64",
            name="ck_engagement_evidence_gap_source_sha",
        ),
        sa.CheckConstraint(
            "occurrence_count > 0", name="ck_engagement_evidence_gap_occurrences"
        ),
    )
    op.create_index(
        "ix_engagement_evidence_gaps_status",
        "engagement_evidence_gaps",
        ["engagement_id", "status", "last_seen_at"],
    )
    op.create_index(
        "ix_engagement_evidence_gaps_domain",
        "engagement_evidence_gaps",
        ["engagement_id", "domain", "last_seen_at"],
    )
    op.create_table(
        "evidence_gap_events",
        sa.Column("event_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("gap_id", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("from_status", sa.String(length=16), nullable=True),
        sa.Column("to_status", sa.String(length=16), nullable=True),
        sa.Column("actor", sa.String(length=256), nullable=False),
        sa.Column("note", sa.String(length=2000), nullable=False),
        sa.Column("source_record_type", sa.String(length=64), nullable=True),
        sa.Column("source_record_id", sa.String(length=128), nullable=True),
        sa.Column("source_record_sha256", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "gap_id"],
            ["engagement_evidence_gaps.engagement_id", "engagement_evidence_gaps.gap_id"],
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "event_type IN ('observed', 'status_changed', 'reopened')",
            name="ck_evidence_gap_event_type",
        ),
        sa.CheckConstraint(
            "from_status IS NULL OR from_status IN "
            "('unresolved', 'in_progress', 'resolved', 'inconclusive')",
            name="ck_evidence_gap_event_from_status",
        ),
        sa.CheckConstraint(
            "to_status IS NULL OR to_status IN "
            "('unresolved', 'in_progress', 'resolved', 'inconclusive')",
            name="ck_evidence_gap_event_to_status",
        ),
    )
    op.create_index(
        "ix_evidence_gap_events_history",
        "evidence_gap_events",
        ["engagement_id", "gap_id", "created_at", "event_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_evidence_gap_events_history", table_name="evidence_gap_events")
    op.drop_table("evidence_gap_events")
    op.drop_index(
        "ix_engagement_evidence_gaps_domain", table_name="engagement_evidence_gaps"
    )
    op.drop_index(
        "ix_engagement_evidence_gaps_status", table_name="engagement_evidence_gaps"
    )
    op.drop_table("engagement_evidence_gaps")
