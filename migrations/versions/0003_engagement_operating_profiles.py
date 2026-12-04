"""Persist explicit Scope mode and execution-impact profile.

Revision ID: 0003_engagement_operating_profiles
Revises: 0002_scope_policy_audit
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_engagement_operating_profiles"
down_revision = "0002_scope_policy_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column(
            "scope_mode",
            sa.String(16),
            nullable=False,
            server_default="scoped",
        ),
    )
    op.add_column(
        "engagements",
        sa.Column(
            "execution_impact_profile",
            sa.String(16),
            nullable=False,
            server_default="passive",
        ),
    )


def downgrade() -> None:
    op.drop_column("engagements", "execution_impact_profile")
    op.drop_column("engagements", "scope_mode")
