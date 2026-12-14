"""Add structured domain and context to persistent CWE hypotheses.

Revision ID: 0032_cwe_hypothesis_context
Revises: 0031_poc_engine
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0032_cwe_hypothesis_context"
down_revision = "0031_poc_engine"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cwe_hypotheses",
        sa.Column("domain", sa.String(32), nullable=False, server_default="general"),
    )
    op.add_column(
        "cwe_hypotheses",
        sa.Column(
            "affected_assets_json", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "cwe_hypotheses",
        sa.Column(
            "preconditions_json", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "cwe_hypotheses",
        sa.Column(
            "alternative_explanations_json", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.create_check_constraint(
        "ck_cwe_hypotheses_domain",
        "cwe_hypotheses",
        "domain IN ('web_api', 'network', 'linux_windows', 'identity_ad', 'mobile', "
        "'wireless', 'cloud', 'containers', 'database', 'source_code', "
        "'iot_firmware', 'network_appliance', 'general')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_cwe_hypotheses_domain", "cwe_hypotheses", type_="check")
    op.drop_column("cwe_hypotheses", "alternative_explanations_json")
    op.drop_column("cwe_hypotheses", "preconditions_json")
    op.drop_column("cwe_hypotheses", "affected_assets_json")
    op.drop_column("cwe_hypotheses", "domain")
