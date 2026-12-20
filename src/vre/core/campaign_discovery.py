"""Read-only campaign discovery orchestration over existing Core services.

This module composes the canonical asset classifier, attack-surface projection,
domain workflow registry, and campaign operation planner. It deliberately owns
no persistence, task creation, authorization decision, or tool execution.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from vre.core.attack_surface import build_attack_surface_map
from vre.core.discovery import (
    describe_operation_prerequisites,
    preferred_entry_point_for_asset,
)
from vre.core.operations import build_campaign_operation_candidates, list_core_operations
from vre.core.surface_workflows import build_surface_workflow_registry


def _stable_id(*parts: str) -> str:
    material = "|".join(parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _context_key(context: Mapping[str, Any]) -> str:
    serialized = json.dumps(
        dict(context),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _asset_evidence_refs(node: Any) -> list[str]:
    refs: set[str] = set()
    for claim in node.classification_claims:
        if claim.get("claim_id"):
            refs.add(f"classification:{claim['claim_id']}")
        if claim.get("source_ref"):
            refs.add(str(claim["source_ref"]))
        if claim.get("observation_id"):
            refs.add(f"observation:{claim['observation_id']}")
    for item in node.provenance:
        if item.get("source_ref"):
            refs.add(str(item["source_ref"]))
        if item.get("observation_id"):
            refs.add(f"observation:{item['observation_id']}")
    return sorted(refs)


def build_campaign_discovery_snapshot(
    *,
    engagement: Mapping[str, Any],
    assets: Sequence[Mapping[str, object] | object],
    observations: Sequence[Mapping[str, object] | object],
    relationships: Sequence[Mapping[str, object] | object],
    inputs_by_operation: Mapping[
        str, Mapping[str, Any] | Sequence[Mapping[str, Any]]
    ] | None = None,
    evidence: Sequence[str] = (),
    verified_evidence: Mapping[str, Mapping[str, Any]] | None = None,
    registry: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    """Build one campaign discovery snapshot from the current engagement state.

    Discovery and classification remain read-only projections over records that
    the caller has already loaded for this engagement. The snapshot keeps asset
    entry-point candidates separate from global operation-plan candidates, and
    preserves the source references that explain each candidate or coverage gap.
    """
    engagement_id = str(engagement.get("engagement_id") or "").strip()
    if not engagement_id:
        raise ValueError("Campaign discovery requires an Engagement identifier.")
    profile = str(engagement.get("assessment_profile") or "black_box").strip().lower()
    if not profile:
        raise ValueError("Campaign discovery requires an assessment profile.")

    operation_records = (
        tuple(registry) if registry is not None else tuple(list_core_operations())
    )
    surface = build_attack_surface_map(
        engagement_id=engagement_id,
        assets=assets,
        observations=observations,
        relationships=relationships,
    )
    workflows = build_surface_workflow_registry(
        surface=surface,
        assessment_profile=profile,
        registry=operation_records,
    )

    candidates_by_asset: dict[str, list[dict[str, object]]] = {}
    for group in workflows.groups:
        for candidate in group.candidates:
            candidates_by_asset.setdefault(candidate.asset_id, []).append(
                candidate.model_dump(mode="json")
            )

    operation_by_id = {
        str(item.get("operation_id")): item for item in operation_records
        if item.get("operation_id")
    }
    combined_inputs: dict[str, list[Mapping[str, Any]]] = {}
    for operation_id, supplied in (inputs_by_operation or {}).items():
        if isinstance(supplied, Mapping):
            contexts = [dict(supplied)]
        elif isinstance(supplied, Sequence) and not isinstance(
            supplied, (str, bytes, bytearray)
        ):
            contexts = [dict(item) for item in supplied if isinstance(item, Mapping)]
        else:
            contexts = []
        if contexts:
            combined_inputs[str(operation_id)] = contexts

    nodes_by_id = {node.asset_id: node for node in surface.nodes}
    inputs_by_asset_operation: dict[tuple[str, str], dict[str, Any]] = {}
    for group in workflows.groups:
        for candidate in group.candidates:
            if candidate.status != "candidate":
                continue
            node = nodes_by_id.get(candidate.asset_id)
            operation = operation_by_id.get(candidate.operation_id)
            if node is None or operation is None:
                continue
            matched = sorted(candidate.matched_entry_points)
            declared_entry_points = tuple(
                str(value) for value in operation.get("entry_points", [])
            )
            preferred_entry_point = preferred_entry_point_for_asset(
                node.asset_type, matched, declared_entry_points
            )
            context: dict[str, Any] = {
                "entry_point": preferred_entry_point,
                "asset_id": node.asset_id,
                "asset_type": node.asset_type,
            }
            for requirement in operation.get("prerequisites", []):
                if not isinstance(requirement, Mapping) or requirement.get("kind") != "input":
                    continue
                accepted_types = requirement.get("asset_types", ())
                if (
                    isinstance(accepted_types, (list, tuple))
                    and node.asset_type in accepted_types
                    and requirement.get("key")
                ):
                    context[str(requirement["key"])] = node.canonical_value
            operation_contexts = combined_inputs.setdefault(
                candidate.operation_id, []
            )
            context_key = _context_key(context)
            if context_key not in {_context_key(item) for item in operation_contexts}:
                operation_contexts.append(context)
            inputs_by_asset_operation[(node.asset_id, candidate.operation_id)] = context

    planner = build_campaign_operation_candidates(
        engagement=engagement,
        inputs_by_operation=combined_inputs,
        evidence=evidence,
        verified_evidence=verified_evidence,
    )
    planner_by_context = {
        (str(item.get("operation_id")), str(item.get("context_key"))): item
        for item in planner.get("candidates", [])
        if isinstance(item, Mapping)
    }

    coverage: list[dict[str, object]] = []
    next_actions: list[dict[str, object]] = []
    for node in surface.nodes:
        candidates = candidates_by_asset.get(node.asset_id, [])
        evidence_refs = _asset_evidence_refs(node)
        conflict_categories = sorted({
            str(item.get("category") or "unknown")
            for item in node.classification_conflicts
        })
        if conflict_categories:
            gap_type = "classification_conflict"
            status = "assessed_with_gaps"
            missing = [
                f"review conflicting {category} claims and their source observations"
                for category in conflict_categories
            ]
        elif node.domain is None:
            gap_type = "asset_domain_unclassified"
            status = "partial"
            missing = [
                "obtain domain/platform evidence sufficient to classify this asset",
                "select a manual or domain-specific assessment entry point",
            ]
        elif node.classification_status != "classified":
            gap_type = "classification_evidence_missing"
            status = "partial"
            missing = [
                "collect at least one provenance-bound observation for this asset",
                "corroborate the asset's platform, role, or technology before narrowing workflows",
            ]
        elif not candidates:
            gap_type = "no_registered_operation_for_entry_point"
            status = "not_assessed"
            missing = [
                "select a supported operation or import additional domain-specific evidence"
            ]
        elif all(item.get("status") == "profile_incompatible" for item in candidates):
            gap_type = "no_profile_compatible_operation"
            status = "assessed_with_gaps"
            missing = [
                "review the assessment profile or choose a compatible manual workflow"
            ]
        else:
            gap_type = None
            status = "partial" if node.classification_status != "classified" else "assessed"
            missing = []

        coverage_id = (
            _stable_id(engagement_id, node.asset_id, gap_type, *evidence_refs)
            if gap_type
            else None
        )
        coverage.append({
            "asset_id": node.asset_id,
            "asset_type": node.asset_type,
            "domain": node.domain,
            "classification_status": node.classification_status,
            "status": status,
            "gap_id": coverage_id,
            "gap_type": gap_type,
            "missing_evidence": missing,
            "evidence_refs": evidence_refs,
            "candidate_operation_count": len(candidates),
            "profile_compatible_operation_count": sum(
                item.get("status") == "candidate" for item in candidates
            ),
        })

        for item in candidates:
            if item.get("status") != "candidate":
                continue
            operation_id = str(item.get("operation_id") or "")
            matched = sorted(
                str(value) for value in item.get("matched_entry_points", [])
            )
            operation = operation_by_id.get(operation_id, {})
            prerequisite_summary = describe_operation_prerequisites(operation)
            required_inputs = prerequisite_summary["required_inputs"]
            required_evidence = prerequisite_summary["required_evidence"]
            action_inputs = inputs_by_asset_operation.get(
                (node.asset_id, operation_id),
                {"entry_point": matched[0] if matched else ""},
            )
            planner_candidate = planner_by_context.get(
                (operation_id, _context_key(action_inputs))
            )
            planner_plan = (
                planner_candidate.get("plan", {})
                if isinstance(planner_candidate, Mapping)
                else {}
            )
            suggested_branches = (
                list(planner_candidate.get("suggested_branches", []))
                if isinstance(planner_candidate, Mapping) else []
            )
            branch_by_operation = {
                str(branch.get("operation", {}).get("operation_id")): branch.get("operation", {})
                for branch in suggested_branches
                if isinstance(branch, Mapping)
                and isinstance(branch.get("operation"), Mapping)
            }
            evidence_requests = []
            for requirement in required_evidence:
                provider_records = [
                    {
                        "operation_id": provider_id,
                        "title": branch_by_operation.get(provider_id, {}).get("title"),
                        "phase": branch_by_operation.get(provider_id, {}).get("phase"),
                        "missing_inputs": list(
                            branch_by_operation.get(provider_id, {}).get(
                                "provider_missing_inputs", []
                            )
                        ),
                        "missing_evidence": list(
                            branch_by_operation.get(provider_id, {}).get(
                                "provider_missing_evidence", []
                            )
                        ),
                    }
                    for provider_id in requirement.get("providers", [])
                ]
                evidence_requests.append({
                    **requirement,
                    "status": (
                        "verified" if requirement.get("key") in {
                            item.get("key") for item in (
                                planner_plan.get("verified_evidence", [])
                                if isinstance(planner_plan, Mapping) else []
                            ) if isinstance(item, Mapping)
                        }
                        else "provider_available" if provider_records
                        else "operator_evidence_required"
                    ),
                    "provider_candidates": provider_records,
                })
            next_actions.append({
                "action_id": _stable_id(
                    engagement_id, node.asset_id, operation_id, *matched
                ),
                "kind": "inspect_operation",
                "asset_id": node.asset_id,
                "asset_type": node.asset_type,
                "asset_value": node.canonical_value,
                "domain": item.get("domain"),
                "phase": item.get("phase"),
                "operation_id": operation_id,
                "title": item.get("title"),
                "reason": (
                    "The registered operation accepts this asset's declared entry "
                    "point; inspect its exact inputs and evidence prerequisites before planning."
                ),
                "matched_entry_points": matched,
                "inputs": dict(action_inputs),
                "required_inputs": required_inputs,
                "required_evidence": required_evidence,
                "evidence_requests": evidence_requests,
                "expected_evidence": list(operation.get("expected_evidence") or []),
                "planner_status": (
                    planner_candidate.get("status")
                    if isinstance(planner_candidate, Mapping)
                    else "not_evaluated"
                ),
                "missing_prerequisites": (
                    list(planner_candidate.get("missing_prerequisites", []))
                    if isinstance(planner_candidate, Mapping) else []
                ),
                "operator_input_requests": (
                    list(planner_candidate.get("operator_input_requests", []))
                    if isinstance(planner_candidate, Mapping) else []
                ),
                "suggested_branches": suggested_branches,
                "forward_candidates": (
                    list(planner_candidate.get("forward_candidates", []))
                    if isinstance(planner_candidate, Mapping) else []
                ),
                "verified_evidence": (
                    list(planner_plan.get("verified_evidence", []))
                    if isinstance(planner_plan, Mapping) else []
                ),
                "evidence_refs": evidence_refs,
                "requires_operator_selection": True,
                "planner_review_required": True,
                "automatic_task_creation": False,
                "automatic_execution": False,
            })

    next_actions.sort(key=lambda item: (
        str(item.get("phase") or ""),
        str(item.get("domain") or ""),
        str(item.get("operation_id") or ""),
        str(item.get("asset_id") or ""),
    ))
    coverage.sort(key=lambda item: (
        str(item.get("domain") or "unknown"),
        str(item.get("asset_type") or ""),
        str(item.get("asset_id") or ""),
    ))

    gap_count = sum(item["gap_id"] is not None for item in coverage)
    context_bound_evidence_categories = sorted({
        str(record.get("key"))
        for candidate in planner.get("candidates", [])
        if isinstance(candidate, Mapping)
        and isinstance(candidate.get("plan"), Mapping)
        for record in candidate["plan"].get("verified_evidence", [])
        if isinstance(record, Mapping) and record.get("key")
    })
    return {
        "engagement_id": engagement_id,
        "entry_point": "campaign_discovery",
        "attack_surface": surface.model_dump(mode="json"),
        "surface_workflows": workflows.model_dump(mode="json"),
        "campaign_operation_candidates": planner,
        "coverage": coverage,
        "next_actions": next_actions,
        "summary": {
            "asset_count": len(surface.nodes),
            "classified_asset_count": sum(
                item["classification_status"] == "classified" for item in coverage
            ),
            "assets_with_conflicts": sum(
                item["gap_type"] == "classification_conflict" for item in coverage
            ),
            "unsupported_asset_count": len(workflows.unsupported_asset_ids),
            "coverage_gap_count": gap_count,
            "asset_operation_candidate_count": len(next_actions),
            "campaign_operation_count": planner["summary"]["operation_count"],
            "campaign_ready_operation_count": planner["summary"]["ready_count"],
            "verified_evidence_category_count": len(context_bound_evidence_categories),
            "verified_evidence_categories": context_bound_evidence_categories,
            "confirmed_relationship_count": surface.confirmed_edge_count,
            "hypothesis_relationship_count": surface.hypothesis_edge_count,
        },
        "automatic_task_creation": False,
        "automatic_execution": False,
        "interpretation": (
            "This is a read-only discovery snapshot, not a completed assessment. "
            "Asset operation candidates are derived from the exact declared asset "
            "entry point and retain classification/observation provenance. Campaign "
            "operation plans are evaluated separately against context-bound verified "
            "Evidence. Missing coverage remains explicit; hypotheses are not promoted "
            "to confirmed relationships, and no recommendation creates or executes a Task."
        ),
    }
