"""Add Kubernetes RBAC asset identities and evidence relationships."""

from __future__ import annotations

from alembic import op

revision = "0018_kubernetes_rbac_inventory"
down_revision = "0017_kubernetes_inventory"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image', 'sbom_document', "
        "'k8s_cluster', 'k8s_node', 'k8s_namespace', 'k8s_workload', 'k8s_pod', "
        "'k8s_service', 'k8s_rbac_role', 'k8s_rbac_binding', "
        "'k8s_service_account', 'k8s_principal')",
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host', 'has_manifest', 'describes_image', 'contains_node', "
        "'contains_namespace', 'contains_resource', 'owns_workload', 'manages_pod', "
        "'schedules_pod', 'selects_pod', 'routes_to_pod', 'binds_subject', "
        "'grants_role', 'uses_service_account')",
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM asset_relationships WHERE relationship_type IN "
        "('binds_subject', 'grants_role', 'uses_service_account')"
    )
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('k8s_rbac_role', 'k8s_rbac_binding', 'k8s_service_account', 'k8s_principal'))"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('k8s_rbac_role', 'k8s_rbac_binding', 'k8s_service_account', 'k8s_principal'))"
    )
    op.execute(
        "DELETE FROM assets WHERE asset_type IN "
        "('k8s_rbac_role', 'k8s_rbac_binding', 'k8s_service_account')"
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host', 'has_manifest', 'describes_image', 'contains_node', "
        "'contains_namespace', 'contains_resource', 'owns_workload', 'manages_pod', "
        "'schedules_pod', 'selects_pod', 'routes_to_pod')",
    )
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image', 'sbom_document', "
        "'k8s_cluster', 'k8s_node', 'k8s_namespace', 'k8s_workload', 'k8s_pod', 'k8s_service')",
    )
