"""Allow SBOM components in the project asset registry.

Revision ID: 0011_software_component_assets
Revises: 0010_cwe_component_context
"""

from __future__ import annotations

from alembic import op

revision = "0011_software_component_assets"
down_revision = "0010_cwe_component_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', "
        "'url', 'application', 'cloud_resource', 'device', 'software_component')",
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM asset_observations "
        "WHERE asset_id IN (SELECT asset_id FROM assets "
        "WHERE asset_type = 'software_component')"
    )
    op.execute(
        "DELETE FROM engagement_assets "
        "WHERE asset_id IN (SELECT asset_id FROM assets "
        "WHERE asset_type = 'software_component')"
    )
    op.execute("DELETE FROM assets WHERE asset_type = 'software_component'")
    op.drop_constraint("ck_assets_type", "assets", type_="check")
    op.create_check_constraint(
        "ck_assets_type",
        "assets",
        "asset_type IN ('ip_address', 'hostname', 'domain', 'network', "
        "'url', 'application', 'cloud_resource', 'device')",
    )
