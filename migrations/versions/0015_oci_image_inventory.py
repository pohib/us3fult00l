"""Add OCI image manifest assets and Docker image inspect provenance."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0015_oci_image_inventory"
down_revision = "0014_docker_container_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image')",
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host', 'has_manifest')",
    )
    op.create_table(
        "docker_image_inventory_imports",
        sa.Column("import_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("source_name", sa.String(length=256), nullable=True),
        sa.Column("image_count", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["sha256"], ["container_inventory_artifacts.sha256"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint("length(source_sha256) = 64", name="ck_docker_image_source_sha256"),
        sa.CheckConstraint("image_count > 0", name="ck_docker_image_count"),
    )
    op.create_index(
        "ix_docker_image_inventory_imports_engagement",
        "docker_image_inventory_imports", ["engagement_id", "imported_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_docker_image_inventory_imports_engagement",
        table_name="docker_image_inventory_imports",
    )
    op.drop_table("docker_image_inventory_imports")
    op.execute("DELETE FROM asset_relationships WHERE relationship_type = 'has_manifest'")
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'oci_image')"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'oci_image')"
    )
    op.execute("DELETE FROM assets WHERE asset_type = 'oci_image'")
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host')",
    )
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image')",
    )
