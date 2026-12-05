"""Add SBOM document assets and exact OCI image digest relationships."""

from __future__ import annotations

from alembic import op

revision = "0016_sbom_oci_image_correlation"
down_revision = "0015_oci_image_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image', 'sbom_document')",
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host', 'has_manifest', 'describes_image')",
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM asset_relationships WHERE relationship_type = 'describes_image'"
    )
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'sbom_document')"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'sbom_document')"
    )
    op.execute("DELETE FROM assets WHERE asset_type = 'sbom_document'")
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host', 'has_manifest')",
    )
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image')",
    )
