"""Add engagement-scoped evidence-backed asset relationships.

Revision ID: 0012_asset_relationships
Revises: 0011_software_component_assets
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0012_asset_relationships"
down_revision = "0011_software_component_assets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "asset_relationships",
        sa.Column("relationship_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("source_asset_id", sa.String(length=36), nullable=False),
        sa.Column("target_asset_id", sa.String(length=36), nullable=False),
        sa.Column("relationship_type", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("source_ref", sa.String(length=512), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("evidence_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.CheckConstraint(
            "relationship_type IN ('contains_component', 'runs_component', "
            "'serves_application', 'hosts_service', 'depends_on')",
            name="ck_asset_relationship_type",
        ),
        sa.CheckConstraint(
            "confidence IN ('high', 'medium', 'low', 'unverified')",
            name="ck_asset_relationship_confidence",
        ),
        sa.CheckConstraint(
            "source_asset_id <> target_asset_id",
            name="ck_asset_relationship_distinct_assets",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["source_asset_id"], ["assets.asset_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_asset_id"], ["assets.asset_id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_asset_relationships_engagement_source",
        "asset_relationships",
        ["engagement_id", "source_asset_id"],
    )
    op.create_index(
        "ix_asset_relationships_engagement_target",
        "asset_relationships",
        ["engagement_id", "target_asset_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_asset_relationships_engagement_target", table_name="asset_relationships")
    op.drop_index("ix_asset_relationships_engagement_source", table_name="asset_relationships")
    op.drop_table("asset_relationships")
