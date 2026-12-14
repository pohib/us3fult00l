"""Add Kubernetes inventory asset identities and evidence relationships."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0017_kubernetes_inventory"
down_revision = "0016_sbom_oci_image_correlation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image', 'sbom_document', "
        "'k8s_cluster', 'k8s_node', 'k8s_namespace', 'k8s_workload', 'k8s_pod', 'k8s_service')",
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
    op.create_table(
        "kubernetes_inventory_imports",
        sa.Column("import_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("source_name", sa.String(length=256), nullable=True),
        sa.Column("cluster_id", sa.String(length=256), nullable=False),
        sa.Column("object_count", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["sha256"], ["container_inventory_artifacts.sha256"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint("length(source_sha256) = 64", name="ck_k8s_source_sha256"),
        sa.CheckConstraint("object_count > 0", name="ck_k8s_object_count"),
    )
    op.create_index(
        "ix_kubernetes_inventory_imports_engagement",
        "kubernetes_inventory_imports", ["engagement_id", "imported_at"],
    )
    op.create_index(
        "ix_kubernetes_inventory_imports_cluster",
        "kubernetes_inventory_imports", ["cluster_id", "imported_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_kubernetes_inventory_imports_cluster",
        table_name="kubernetes_inventory_imports",
    )
    op.drop_index(
        "ix_kubernetes_inventory_imports_engagement",
        table_name="kubernetes_inventory_imports",
    )
    op.drop_table("kubernetes_inventory_imports")
    op.execute(
        "DELETE FROM asset_relationships WHERE relationship_type IN "
        "('contains_node', 'contains_namespace', 'contains_resource', 'owns_workload', "
        "'manages_pod', 'schedules_pod', 'selects_pod', 'routes_to_pod')"
    )
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('k8s_cluster', 'k8s_node', 'k8s_namespace', 'k8s_workload', 'k8s_pod', 'k8s_service'))"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('k8s_cluster', 'k8s_node', 'k8s_namespace', 'k8s_workload', 'k8s_pod', 'k8s_service'))"
    )
    op.execute(
        "DELETE FROM assets WHERE asset_type IN "
        "('k8s_cluster', 'k8s_node', 'k8s_namespace', 'k8s_workload', 'k8s_pod', 'k8s_service')"
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host', 'has_manifest', 'describes_image')",
    )
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type", "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image', 'oci_image', 'sbom_document')",
    )
