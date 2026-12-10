"""Track contradictory evidence on CWE hypotheses.

Revision ID: 0033_cwe_contradictory_evidence
Revises: 0032_cwe_hypothesis_context
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0033_cwe_contradictory_evidence"
down_revision = "0032_cwe_hypothesis_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cwe_hypotheses",
        sa.Column(
            "contradictory_evidence_refs_json", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("cwe_hypotheses", "contradictory_evidence_refs_json")
