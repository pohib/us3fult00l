"""Add Docker container inventory evidence and asset identities."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0014_docker_container_inventory"
down_revision = "0013_sbom_source_artifacts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', 'url', "
        "'application', 'cloud_resource', 'device', 'software_component', "
        "'host', 'container_instance', 'container_image')",
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type",
        "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on', 'runs_image', "
        "'runs_on_host')",
    )
    op.create_table(
        "container_inventory_artifacts",
        sa.Column("sha256", sa.String(length=64), primary_key=True),
        sa.Column("media_type", sa.String(length=128), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="ck_container_inventory_sha256"),
        sa.CheckConstraint("size_bytes >= 0", name="ck_container_inventory_size"),
        sa.CheckConstraint(
            "octet_length(content) = size_bytes", name="ck_container_inventory_content_size"
        ),
    )
    op.create_table(
        "container_inventory_imports",
        sa.Column("import_id", sa.String(length=36), primary_key=True),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("source_sha256", sa.String(length=64), nullable=False),
        sa.Column("source_name", sa.String(length=256), nullable=True),
        sa.Column("container_count", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=256), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"], ["engagements.engagement_id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["sha256"], ["container_inventory_artifacts.sha256"], ondelete="RESTRICT"
        ),
        sa.CheckConstraint(
            "length(source_sha256) = 64",
            name="ck_container_inventory_source_sha256",
        ),
    )
    op.create_index(
        "ix_container_inventory_imports_engagement",
        "container_inventory_imports",
        ["engagement_id", "imported_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_container_inventory_imports_engagement",
        table_name="container_inventory_imports",
    )
    op.drop_table("container_inventory_imports")
    op.drop_table("container_inventory_artifacts")
    op.execute(
        "DELETE FROM asset_relationships "
        "WHERE relationship_type IN ('runs_image', 'runs_on_host')"
    )
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('host', 'container_instance', 'container_image'))"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('host', 'container_instance', 'container_image'))"
    )
    op.execute(
        "DELETE FROM assets WHERE asset_type IN "
        "('host', 'container_instance', 'container_image')"
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type",
        "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on')",
    )
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', "
        "'url', 'application', 'cloud_resource', 'device', 'software_component')",
    )
", name="ck_container_inventory_source_sha256"),
        sa.CheckConstraint("container_count > 0", name="ck_container_inventory_count"),
    )
    op.create_index(
        "ix_container_inventory_imports_engagement",
        "container_inventory_imports",
        ["engagement_id", "imported_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_container_inventory_imports_engagement",
        table_name="container_inventory_imports",
    )
    op.drop_table("container_inventory_imports")
    op.drop_table("container_inventory_artifacts")
    op.execute(
        "DELETE FROM asset_relationships "
        "WHERE relationship_type IN ('runs_image', 'runs_on_host')"
    )
    op.execute(
        "DELETE FROM asset_observations WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('host', 'container_instance', 'container_image'))"
    )
    op.execute(
        "DELETE FROM engagement_assets WHERE asset_id IN "
        "(SELECT asset_id FROM assets WHERE asset_type IN "
        "('host', 'container_instance', 'container_image'))"
    )
    op.execute(
        "DELETE FROM assets WHERE asset_type IN "
        "('host', 'container_instance', 'container_image')"
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type",
        "asset_relationships",
        "relationship_type IN ('contains_component', 'runs_component', "
        "'serves_application', 'hosts_service', 'depends_on')",
    )
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', "
        "'url', 'application', 'cloud_resource', 'device', 'software_component')",
    )
