"""Persist structured component context with CWE hypotheses.

Revision ID: 0010_cwe_component_context
Revises: 0009_merge_task_retry_and_cwe
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010_cwe_component_context"
down_revision = "0009_merge_task_retry_and_cwe"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cwe_hypotheses",
        sa.Column(
            "component_context_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("cwe_hypotheses", "component_context_json")
