"""Add project asset identities and engagement-scoped observations.

Revision ID: 0006_assets
Revises: 0005_worker_artifacts
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006_assets"
down_revision = "0005_worker_artifacts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_engagements_id_project", "engagements", ["engagement_id", "project_id"]
    )
    op.create_table(
        "assets",
        sa.Column("asset_id", sa.String(36), primary_key=True),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column("asset_type", sa.String(32), nullable=False),
        sa.Column("canonical_value", sa.String(2048), nullable=False),
        sa.Column("display_name", sa.String(256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.project_id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "project_id",
            "asset_type",
            "canonical_value",
            name="uq_assets_project_identity",
        ),
        sa.UniqueConstraint("asset_id", "project_id", name="uq_assets_id_project"),
        sa.CheckConstraint(
            "length(canonical_value) BETWEEN 1 AND 2048",
            name="ck_assets_canonical_value",
        ),
        sa.CheckConstraint(
            "asset_type IN ('ip_address', 'hostname', 'domain', 'network', "
            "'url', 'application', 'cloud_resource', 'device')",
            name="ck_assets_type",
        ),
    )
    op.create_index("idx_assets_project_type", "assets", ["project_id", "asset_type"])
    op.create_table(
        "engagement_assets",
        sa.Column("engagement_id", sa.String(36), primary_key=True),
        sa.Column("asset_id", sa.String(36), primary_key=True),
        sa.Column("project_id", sa.String(36), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("linked_by", sa.String(256), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "project_id"],
            ["engagements.engagement_id", "engagements.project_id"],
            ondelete="RESTRICT",
            name="fk_engagement_assets_engagement_project",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id", "project_id"],
            ["assets.asset_id", "assets.project_id"],
            ondelete="RESTRICT",
            name="fk_engagement_assets_asset_project",
        ),
    )
    op.create_index(
        "idx_engagement_assets_project",
        "engagement_assets",
        ["project_id", "engagement_id", "last_seen"],
    )
    op.create_table(
        "asset_observations",
        sa.Column("observation_id", sa.String(36), primary_key=True),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("source", sa.String(128), nullable=False),
        sa.Column("source_ref", sa.String(512), nullable=True),
        sa.Column("confidence", sa.String(16), nullable=False),
        sa.Column(
            "details_json",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(256), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id", "asset_id"],
            ["engagement_assets.engagement_id", "engagement_assets.asset_id"],
            ondelete="RESTRICT",
            name="fk_asset_observations_engagement_asset",
        ),
        sa.CheckConstraint(
            "confidence IN ('high', 'medium', 'low', 'unverified')",
            name="ck_asset_observations_confidence",
        ),
    )
    op.create_index(
        "idx_asset_observations_asset_time",
        "asset_observations",
        ["engagement_id", "asset_id", "observed_at"],
    )
    op.execute(
        """
        CREATE FUNCTION prevent_asset_observation_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Asset observations are append-only';
        END;
        $$;
        """
    )
    op.execute(
        "CREATE TRIGGER asset_observations_append_only "
        "BEFORE UPDATE OR DELETE ON asset_observations "
        "FOR EACH ROW EXECUTE FUNCTION prevent_asset_observation_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS asset_observations_append_only ON asset_observations"
    )
    op.execute("DROP FUNCTION IF EXISTS prevent_asset_observation_mutation()")
    op.drop_index("idx_asset_observations_asset_time", table_name="asset_observations")
    op.drop_table("asset_observations")
    op.drop_index("idx_engagement_assets_project", table_name="engagement_assets")
    op.drop_table("engagement_assets")
    op.drop_index("idx_assets_project_type", table_name="assets")
    op.drop_table("assets")
    op.drop_constraint("uq_engagements_id_project", "engagements", type_="unique")
