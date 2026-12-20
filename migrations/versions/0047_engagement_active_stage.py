"""Persist the currently selected assessment stage on its Engagement.

Revision ID: 0047_engagement_active_stage
Revises: 0046_campaign_stage_progress
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0047_engagement_active_stage"
down_revision = "0046_campaign_stage_progress"
branch_labels = None
depends_on = None

_STAGE_IDS = (
    "engagement_setup", "external_reconnaissance", "vulnerability_research",
    "poc_engineering", "initial_access", "internal_reconnaissance",
    "privilege_escalation_research", "persistence_research",
    "post_exploitation_research", "lateral_movement_pivot_research",
    "cleanup_recovery", "reporting",
)


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column("active_stage_id", sa.String(64), nullable=True),
    )
    values = ", ".join(f"'{value}'" for value in _STAGE_IDS)
    op.create_check_constraint(
        "ck_engagement_active_stage",
        "engagements",
        f"active_stage_id IS NULL OR active_stage_id IN ({values})",
    )


def downgrade() -> None:
    op.drop_constraint("ck_engagement_active_stage", "engagements", type_="check")
    op.drop_column("engagements", "active_stage_id")
