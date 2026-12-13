"""Add explicit network service endpoint asset identities."""

from __future__ import annotations

from alembic import op

revision = "0039_network_service_assets"
down_revision = "0038_attack_path_claims"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'network_service', 'cloud_resource', 'device', "
        "'software_component', 'host', 'container_instance', 'container_image', "
        "'oci_image', 'sbom_document', 'k8s_cluster', 'k8s_node', "
        "'k8s_namespace', 'k8s_workload', 'k8s_pod', 'k8s_service', "
        "'k8s_rbac_role', 'k8s_rbac_binding', 'k8s_service_account', "
        "'k8s_principal')",
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM attack_path_claims WHERE source_asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service') "
        "OR terminal_asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service') "
        "OR relationship_ids && ARRAY(SELECT relationship_id FROM asset_relationships "
        "WHERE source_asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service') "
        "OR target_asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service'))"
    )
    op.execute(
        "DELETE FROM asset_relationships WHERE source_asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service') "
        "OR target_asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service')"
    )
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service')"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type = 'network_service')"
    )
    op.execute("DELETE FROM assets WHERE asset_type = 'network_service'")
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image', "
        "'sbom_document', 'k8s_cluster', 'k8s_node', 'k8s_namespace', "
        "'k8s_workload', 'k8s_pod', 'k8s_service', 'k8s_rbac_role', "
        "'k8s_rbac_binding', 'k8s_service_account', 'k8s_principal')",
    )
