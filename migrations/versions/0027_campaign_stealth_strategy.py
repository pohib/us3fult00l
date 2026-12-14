"""Persist campaign-wide Stealth Strategy and immutable task snapshots."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0027_campaign_stealth_strategy"
down_revision = "0026_report_metadata_integrity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column(
            "stealth_strategy_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column(
        "tasks",
        sa.Column(
            "stealth_strategy_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("tasks", "stealth_strategy_json")
    op.drop_column("engagements", "stealth_strategy_json")
