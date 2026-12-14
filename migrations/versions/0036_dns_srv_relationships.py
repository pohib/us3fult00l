"""Allow DNS SRV service-advertisement relationships."""

from __future__ import annotations

from alembic import op

revision = "0036_dns_srv_relationships"
down_revision = "0035_dns_hostname_relationships"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        "ck_asset_relationship_type", "asset_relationships", type_="check"
    )
    op.create_check_constraint(
        "ck_asset_relationship_type",
        "asset_relationships",
        "relationship_type IN ("
        "'contains_component', 'runs_component', 'serves_application', "
        "'hosts_service', 'depends_on', 'runs_image', 'runs_on_host', "
        "'has_manifest', 'describes_image', 'contains_node', "
        "'contains_namespace', 'contains_resource', 'owns_workload', "
        "'manages_pod', 'schedules_pod', 'selects_pod', 'routes_to_pod', "
        "'binds_subject', 'grants_role', 'uses_service_account', "
        "'resolves_to', 'aliases_to', 'mail_routes_to', 'uses_nameserver', "
        "'advertises_service')",
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM asset_relationships "
        "WHERE relationship_type = 'advertises_service'"
    )
    op.drop_constraint(
        "ck_asset_relationship_type", "asset_relationships", type_="check"
    )
    op.create_check_constraint(
        "ck_asset_relationship_type",
        "asset_relationships",
        "relationship_type IN ("
        "'contains_component', 'runs_component', 'serves_application', "
        "'hosts_service', 'depends_on', 'runs_image', 'runs_on_host', "
        "'has_manifest', 'describes_image', 'contains_node', "
        "'contains_namespace', 'contains_resource', 'owns_workload', "
        "'manages_pod', 'schedules_pod', 'selects_pod', 'routes_to_pod', "
        "'binds_subject', 'grants_role', 'uses_service_account', "
        "'resolves_to', 'aliases_to', 'mail_routes_to', 'uses_nameserver')",
    )
