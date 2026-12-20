"""Persist explicit campaign assessment-stage progress and its audit history.

Revision ID: 0046_campaign_stage_progress
Revises: 0045_task_priority
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0046_campaign_stage_progress"
down_revision = "0045_task_priority"
branch_labels = None
depends_on = None

_STAGE_IDS = (
    "engagement_setup", "external_reconnaissance", "vulnerability_research",
    "poc_engineering", "initial_access", "internal_reconnaissance",
    "privilege_escalation_research", "persistence_research",
    "post_exploitation_research", "lateral_movement_pivot_research",
    "cleanup_recovery", "reporting",
)
_STATUSES = ("not_started", "in_progress", "completed", "skipped")


def upgrade() -> None:
    stages = ", ".join(f"'{value}'" for value in _STAGE_IDS)
    statuses = ", ".join(f"'{value}'" for value in _STATUSES)
    op.create_table(
        "engagement_stage_progress",
        sa.Column("engagement_id", sa.String(36),
                  sa.ForeignKey("engagements.engagement_id", ondelete="CASCADE"),
                  primary_key=True),
        sa.Column("stage_id", sa.String(64), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="not_started"),
        sa.Column("visit_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("skipped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(f"stage_id IN ({stages})", name="ck_stage_progress_stage"),
        sa.CheckConstraint(f"status IN ({statuses})", name="ck_stage_progress_status"),
        sa.CheckConstraint("visit_count >= 0", name="ck_stage_progress_visit_count"),
    )
    op.create_index(
        "idx_engagement_stage_progress_status",
        "engagement_stage_progress", ["engagement_id", "status", "stage_id"],
    )
    op.create_table(
        "engagement_stage_events",
        sa.Column("event_id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("engagement_id", sa.String(36),
                  sa.ForeignKey("engagements.engagement_id", ondelete="RESTRICT"),
                  nullable=False),
        sa.Column("stage_id", sa.String(64), nullable=False),
        sa.Column("previous_status", sa.String(16), nullable=True),
        sa.Column("new_status", sa.String(16), nullable=False),
        sa.Column("event_type", sa.String(24), nullable=False),
        sa.Column("actor", sa.String(256), nullable=False),
        sa.Column("reason", sa.String(2000), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(f"stage_id IN ({stages})", name="ck_stage_event_stage"),
        sa.CheckConstraint(f"new_status IN ({statuses})", name="ck_stage_event_new_status"),
        sa.CheckConstraint(
            f"previous_status IS NULL OR previous_status IN ({statuses})",
            name="ck_stage_event_previous_status",
        ),
        sa.CheckConstraint(
            "event_type IN ('started', 'completed', 'skipped', 'reopened')",
            name="ck_stage_event_type",
        ),
    )
    op.create_index(
        "idx_engagement_stage_events_history",
        "engagement_stage_events", ["engagement_id", "stage_id", "event_id"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_engagement_stage_event_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $
        BEGIN
            RAISE EXCEPTION 'Engagement stage events are append-only';
        END;
        $;
        """
    )
    op.execute(
        "CREATE TRIGGER engagement_stage_events_append_only "
        "BEFORE UPDATE OR DELETE ON engagement_stage_events "
        "FOR EACH ROW EXECUTE FUNCTION prevent_engagement_stage_event_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS engagement_stage_events_append_only "
        "ON engagement_stage_events"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_engagement_stage_event_mutation()")
    op.drop_index("idx_engagement_stage_events_history", table_name="engagement_stage_events")
    op.drop_table("engagement_stage_events")
    op.drop_index("idx_engagement_stage_progress_status", table_name="engagement_stage_progress")
    op.drop_table("engagement_stage_progress")
