"""Allow evidence-backed DNS hostname-record relationships."""

from __future__ import annotations

from alembic import op

revision = "0035_dns_hostname_relationships"
down_revision = "0034_dns_resolution"
branch_labels = None
depends_on = None


_BASE_TYPES = (
    "'contains_component', 'runs_component', 'serves_application', "
    "'hosts_service', 'depends_on', 'runs_image', 'runs_on_host', "
    "'has_manifest', 'describes_image', 'contains_node', 'contains_namespace', "
    "'contains_resource', 'owns_workload', 'manages_pod', 'schedules_pod', "
    "'selects_pod', 'routes_to_pod', 'binds_subject', 'grants_role', "
    "'uses_service_account', 'resolves_to'"
)


def upgrade() -> None:
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN (" + _BASE_TYPES + ", "
        "'aliases_to', 'mail_routes_to', 'uses_nameserver')",
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM asset_relationships WHERE relationship_type IN "
        "('aliases_to', 'mail_routes_to', 'uses_nameserver')"
    )
    op.drop_constraint("ck_asset_relationship_type", "asset_relationships", type_="check")
    op.create_check_constraint(
        "ck_asset_relationship_type", "asset_relationships",
        "relationship_type IN (" + _BASE_TYPES + ")",
    )
