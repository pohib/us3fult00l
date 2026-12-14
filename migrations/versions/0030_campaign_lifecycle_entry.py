"""Persist the campaign lifecycle starting phase independently of tool input entry points."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0030_campaign_lifecycle_entry"
down_revision = "0029_task_stealth_version"
branch_labels = None
depends_on = None

_ENTRY_POINTS = (
    "campaign_planning", "external_reconnaissance", "enumeration",
    "vulnerability_assessment", "vulnerability_research", "exploit_research",
    "exploit_poc", "initial_access", "internal_reconnaissance",
    "privilege_escalation", "persistence_assessment", "lateral_movement",
    "post_exploitation", "cleanup_recovery", "reporting",
)


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column("lifecycle_entry_point", sa.String(64), nullable=False,
                  server_default="external_reconnaissance"),
    )
    values = ", ".join(f"'{value}'" for value in _ENTRY_POINTS)
    op.create_check_constraint(
        "ck_engagement_lifecycle_entry_point", "engagements",
        f"lifecycle_entry_point IN ({values})",
    )


def downgrade() -> None:
    op.drop_constraint("ck_engagement_lifecycle_entry_point", "engagements", type_="check")
    op.drop_column("engagements", "lifecycle_entry_point")
