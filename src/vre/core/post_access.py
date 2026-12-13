"""Conservative, read-only post-access analysis from recorded engagement evidence.

This module produces review hypotheses only. It never tests reachability, executes
commands, collects credentials, or upgrades observations into confirmed attack paths.
"""

from __future__ import annotations

import collections.abc
import typing


_REVIEWABLE_RELATIONSHIPS = {
    "hosts_service": "service_inventory_review",
    "serves_application": "application_surface_review",
    "resolves_to": "name_resolution_review",
    "contains_node": "infrastructure_boundary_review",
    "contains_namespace": "infrastructure_boundary_review",
    "contains_resource": "infrastructure_boundary_review",
    "owns_workload": "workload_identity_review",
    "manages_pod": "workload_identity_review",
    "uses_service_account": "service_identity_review",
    "binds_subject": "authorization_boundary_review",
    "grants_role": "authorization_boundary_review",
    "routes_to_pod": "workload_network_review",
    "selects_pod": "workload_network_review",
    "advertises_service": "service_inventory_review",
}


def build_post_access_hypotheses(
    access_contexts: collections.abc.Sequence[typing.Any],
    assets: collections.abc.Sequence[dict[str, typing.Any]],
    relationships: collections.abc.Sequence[typing.Any],
    *,
    selected_session_id: str | None = None,
) -> list[dict[str, str]]:
    """Derive review items from active access metadata and observed asset relations.

    The output deliberately labels every item as a hypothesis. A validated
    Access Context describes operator-reviewed access metadata; it is not proof
    that adjacent assets are reachable or that a privilege boundary is bypassable.
    """
    asset_by_id = {
        str(item["asset"].asset_id): item["asset"]
        for item in assets
        if isinstance(item, dict) and item.get("asset") is not None
    }
    output: list[dict[str, str]] = []
    for context in access_contexts:
        session_id = str(context.session_id)
        if selected_session_id is not None and session_id != selected_session_id:
            continue
        if context.state not in {"observed", "validated"}:
            continue
        asset_id = str(context.asset_id) if context.asset_id else ""
        asset = asset_by_id.get(asset_id)
        asset_label = (
            f"{asset.asset_type}: {asset.canonical_value}" if asset is not None
            else "No linked asset"
        )
        common = {
            "session_id": session_id,
            "principal": str(context.principal),
            "asset": asset_label,
            "status": "hypothesis",
            "confidence": "unverified",
        }
        if asset is None:
            output.append({
                **common,
                "analysis": "asset_linkage_gap",
                "basis": (
                    "Access metadata has no engagement-linked asset; "
                    "link and review the target."
                ),
            })
            continue

        privilege = str(context.privilege)
        if privilege in {"unknown", "user", "service"}:
            output.append({
                **common,
                "analysis": "privilege_boundary_review",
                "basis": (
                    f"Recorded privilege is '{privilege}'; review effective permissions "
                    "and documented boundaries using approved evidence."
                ),
            })
        else:
            output.append({
                **common,
                "analysis": "privilege_context_review",
                "basis": (
                    f"Recorded privilege is '{privilege}'; independently verify its "
                    "scope and avoid inferring additional privileges."
                ),
            })

        for relationship in relationships:
            if relationship.source_asset_id == asset_id:
                neighbor_id = str(relationship.target_asset_id)
            elif relationship.target_asset_id == asset_id:
                neighbor_id = str(relationship.source_asset_id)
            else:
                continue
            analysis = _REVIEWABLE_RELATIONSHIPS.get(
                str(relationship.relationship_type)
            )
            if analysis is None:
                continue
            neighbor = asset_by_id.get(neighbor_id)
            neighbor_label = (
                f"{neighbor.asset_type}: {neighbor.canonical_value}"
                if neighbor is not None else "unresolved asset"
            )
            output.append({
                **common,
                "analysis": analysis,
                "basis": (
                    f"Observed relationship '{relationship.relationship_type}' "
                    f"({relationship.confidence}) references {neighbor_label}; "
                    "confirm scope and actual access independently."
                ),
            })
    return output
