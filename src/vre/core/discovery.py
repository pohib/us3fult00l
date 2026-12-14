"""Deterministic initial-entry-point discovery over the Core operation registry."""

from __future__ import annotations

from collections.abc import Mapping

from vre.core.operations import list_core_operations

# Asset identity types are translated to the input vocabulary already declared
# by Core operations. This is an adapter, not a second operation catalogue.
_ENTRY_POINT_ALIASES: dict[str, tuple[str, ...]] = {
    "ip_address": ("ip", "network_target"),
    "network": ("cidr", "network_target"),
    "hostname": ("hostname",),
    "domain": ("domain", "hostname"),
    "url": ("web_url",),
    "application": ("web_url",),
    "source_repository": ("source_repository",),
    "source_archive": ("source_archive",),
    "sbom_document": ("sbom",),
    "k8s_cluster": ("kubernetes_cluster", "kubernetes_inventory"),
    "k8s_node": ("kubernetes_inventory",),
    "k8s_namespace": ("kubernetes_inventory",),
    "k8s_workload": ("kubernetes_inventory",),
    "k8s_pod": ("kubernetes_inventory",),
    "k8s_service": ("kubernetes_inventory",),
    "manual": (),
    "unknown": (),
}

_VALID_PROFILES = frozenset({"black_box", "gray_box", "white_box", "hybrid"})


def build_assessment_discovery_plan(
    *,
    entry_point_type: str,
    assessment_profile: str = "black_box",
    registry: tuple[Mapping[str, object], ...] | None = None,
) -> dict[str, object]:
    """Select applicable Core operations for one explicit starting point.

    The result is advisory only. It does not create tasks, execute tools,
    assert authorization, or imply that a preceding lifecycle phase is needed.
    """
    normalized_type = entry_point_type.strip().lower()
    if not normalized_type:
        raise ValueError("Entry-point type cannot be empty.")
    profile = assessment_profile.strip().lower()
    if profile not in _VALID_PROFILES:
        raise ValueError("Unsupported assessment profile.")

    tokens = _ENTRY_POINT_ALIASES.get(normalized_type, (normalized_type,))
    operations = registry if registry is not None else tuple(list_core_operations())
    candidates: list[dict[str, object]] = []
    for operation in operations:
        operation_entry_points = tuple(operation.get("entry_points", ()))
        # Wildcard operations are generic review workflows, not initial
        # discovery providers. They remain available through the normal planner.
        matched = sorted(set(tokens).intersection(operation_entry_points))
        if not matched:
            continue
        profiles = tuple(operation.get("assessment_profiles", ()))
        compatible = profile in profiles
        candidates.append({
            "operation_id": operation.get("operation_id"),
            "title": operation.get("title"),
            "domain": operation.get("domain"),
            "phase": operation.get("phase"),
            "matched_entry_points": matched,
            "status": "candidate" if compatible else "profile_incompatible",
            "assessment_profile": profile,
            "automatic_execution": False,
        })

    candidates.sort(
        key=lambda item: (
            str(item.get("domain") or ""),
            str(item.get("phase") or ""),
            str(item.get("operation_id") or ""),
        )
    )
    return {
        "status": "candidates" if candidates else "unsupported_entry_point",
        "entry_point_type": normalized_type,
        "entry_point_tokens": list(tokens),
        "assessment_profile": profile,
        "candidates": candidates,
        "automatic_execution": False,
        "authorization": "not_evaluated",
        "limitations": [
            "Candidates are derived from declared Core operation metadata.",
            "Inspect prerequisites with the Core Planner before preparing work.",
            "Scope and action policy must be evaluated independently.",
            "No task is created and no tool is executed.",
        ],
    }
