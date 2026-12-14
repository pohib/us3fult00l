"""Deterministic follow-up planning for persisted Kubernetes assessment evidence."""

from __future__ import annotations

import hashlib
from typing import Any

from vre.core.models import (
    CoverageDimension,
    CoverageSummary,
    EvidenceGapRecord,
    FollowUpRecommendation,
)

_MAX_PLANNER_GAPS = 500


def _identity(path: dict[str, Any]) -> tuple[str, str, str | None, str | None]:
    actor = f"{path.get('actor_kind') or 'unknown'}:{path.get('actor_name') or 'unknown'}"
    if path.get("actor_namespace"):
        actor += f"@{path['actor_namespace']}"
    target = f"{path.get('target_kind') or 'unknown'}:{path.get('target_name') or '*'}"
    namespace = path.get("target_namespace")
    return actor, target, namespace, path.get("path_kind") or "unknown"


def _stable_id(material: str) -> str:
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


def build_kubernetes_follow_up_plan(analysis: dict[str, Any]) -> dict[str, Any]:
    """Convert Kubernetes analysis gaps into deterministic, non-executable guidance.

    The planner consumes normalized analysis only. It never authorizes or executes
    actions, changes finding status, or creates Attack Graph relationships.
    """
    if analysis.get("analysis_type") != "kubernetes_inventory_rbac_temporal":
        raise ValueError("Unsupported analysis type for Kubernetes follow-up planning.")
    cluster_id = analysis.get("cluster_id")
    if not isinstance(cluster_id, str) or not cluster_id.strip():
        raise ValueError("Kubernetes planner requires an explicit cluster identity.")
    if analysis.get("confirmation_status") != "not_confirmed":
        raise ValueError("Kubernetes planner refuses analysis with an invalid confirmation state.")
    if (
        analysis.get("findings_created") is not False
        or analysis.get("attack_graph_edges_created") is not False
    ):
        raise ValueError("Kubernetes planner input must not claim finding or graph mutation.")

    rbac = analysis.get("rbac_analysis") or {}
    raw_paths = rbac.get("privilege_paths") or []
    grouped: dict[tuple[str, str, str | None, str], dict[str, Any]] = {}
    for path in raw_paths:
        if not isinstance(path, dict) or path.get("status") != "potential":
            continue
        actor, target, namespace, path_kind = _identity(path)
        key = (actor, target, namespace, path_kind)
        item = grouped.setdefault(key, {
            "actor": actor,
            "target": target,
            "target_namespace": namespace,
            "path_kind": path_kind,
            "missing_evidence": set(),
            "conditions": set(),
            "binding_uids": set(),
            "role_uids": set(),
            "rule_indices": set(),
        })
        item["missing_evidence"].update(
            value for value in path.get("missing_evidence", [])
            if isinstance(value, str) and value.strip()
        )
        item["conditions"].update(
            value for value in path.get("conditions", [])
            if isinstance(value, str) and value.strip()
        )
        for field, output in (
            ("binding_uid", "binding_uids"),
            ("role_uid", "role_uids"),
            ("rule_index", "rule_indices"),
        ):
            value = path.get(field)
            if value is not None:
                item[output].add(value)

    gaps: list[dict[str, Any]] = []
    recommendations: list[dict[str, Any]] = []
    for key in sorted(grouped, key=repr):
        item = grouped[key]
        missing = sorted(item["missing_evidence"])
        # A candidate without an explicit gap is not a useful executable plan.
        if not missing:
            continue
        actor = item["actor"]
        target = item["target"]
        namespace = item["target_namespace"]
        path_kind = item["path_kind"]
        gap_id = _stable_id("|".join((cluster_id, actor, target, namespace or "", path_kind)))
        evidence_refs = {
            "binding_uids": sorted(item["binding_uids"]),
            "role_uids": sorted(item["role_uids"]),
            "rule_indices": sorted(item["rule_indices"]),
        }
        gap = {
            "gap_id": gap_id,
            "cluster_id": cluster_id,
            "gap_type": "kubernetes_privilege_path_validation",
            "domain": "kubernetes_rbac",
            "source_type": "kubernetes_assessment",
            "source_ref": f"kubernetes://{cluster_id}/assessment",
            "subject_refs": [
                *sorted(item["binding_uids"]),
                *sorted(item["role_uids"]),
            ],
            "path_kind": path_kind,
            "actor": actor,
            "target": target,
            "target_namespace": namespace,
            "status": "unresolved",
            "missing_evidence": missing,
            "conditions": sorted(item["conditions"]),
            "evidence_refs": evidence_refs,
            "confirmation_status": "not_confirmed",
        }
        gaps.append(gap)
        target_label = target + (f" in namespace {namespace}" if namespace else "")
        recommendations.append({
            "recommendation_id": gap_id,
            "evidence_gap_id": gap_id,
            "source_domain": "kubernetes_rbac",
            "source_ref": f"kubernetes://{cluster_id}/assessment",
            "reason": (
                f"Static Kubernetes RBAC analysis identified a potential {path_kind} "
                f"capability for {actor} targeting {target_label}. Configuration alone "
                "does not establish effective authorization or successful access."
            ),
            "target": f"kubernetes://{cluster_id}/{target_label}",
            "missing_data": missing,
            "objective": f"Validate Kubernetes {path_kind} evidence",
            "tool": "kubernetes-evidence-review",
            "command": (
                "No command generated. Collect the listed read-only authorization, "
                "API-server, admission, identity, and runtime evidence through the "
                "approved Kubernetes assessment workflow."
            ),
            "tool_executable": False,
            "tool_selection_reason": (
                "This is an evidence-collection task, not a registered command adapter."
            ),
            "tool_constraints": [
                "No request is executed by the planner.",
                "Operator must select an allowed diagnostic action and target.",
                "Scope, impact policy, operating mode, approvals, and audit remain enforced "
                "by the normal task lifecycle.",
            ],
            "expected_evidence": (
                "Independently observed authorization decision and the runtime or "
                "admission evidence needed to validate this candidate."
            ),
            "priority": "high" if path_kind in {
                "kubelet_api_proxy_access", "read_secrets", "rbac_mutation",
                "rbac_binding_mutation", "service_account_token_creation",
            } else "medium",
            "status": "suggested",
            "next_action": (
                "Collect each missing evidence item independently. Preserve denied, "
                "unavailable, and inconclusive observations as such; do not promote "
                "this candidate to confirmed from static RBAC configuration."
            ),
        })

    # Ownership resolution is separate from temporal audit correlation. Missing or
    # ambiguous controller references are explicit evidence gaps, never graph edges.
    ownership = (analysis.get("controller_ownership_analysis") or {}).get("current") or {}
    ownership_gaps = 0
    missing_by_status = {
        "ambiguous_controller_references": (
            "one authoritative ownerReference with controller=true"
        ),
        "ambiguous_owner_uid": "a unique owner object UID in the selected cluster",
        "owner_not_found": "the referenced owner object with matching UID",
        "owner_identity_mismatch": (
            "an owner object matching the referenced UID, kind, name and namespace"
        ),
        "controller_chain_invalid": "a complete acyclic controller chain within the depth limit",
    }
    for item in ownership.get("items", []):
        if not isinstance(item, dict):
            continue
        status = item.get("status")
        missing_item = missing_by_status.get(status)
        if missing_item is None:
            continue
        child_uid = str(item.get("child_uid") or "")
        child_kind = str(item.get("child_kind") or "KubernetesObject")
        child_name = str(item.get("child_name") or child_uid or "unknown")
        gap_id = _stable_id(
            f"{cluster_id}|controller-owner|{child_uid}|{status}"
        )
        missing = [missing_item]
        owner_uid = item.get("controller_owner_uid")
        subject_refs = [child_uid] if child_uid else []
        if owner_uid:
            subject_refs.append(str(owner_uid))
        evidence_refs = {
            "child_uid": child_uid,
            "controller_owner_uid": owner_uid,
            "controller_owner_kind": item.get("controller_owner_kind"),
            "controller_owner_name": item.get("controller_owner_name"),
            "resolution_status": status,
        }
        gaps.append({
            "gap_id": gap_id,
            "cluster_id": cluster_id,
            "gap_type": "kubernetes_controller_ownership_resolution",
            "domain": "kubernetes_controller_ownership",
            "source_type": "kubernetes_assessment",
            "source_ref": f"kubernetes://{cluster_id}/assessment",
            "subject_refs": subject_refs,
            "path_kind": "controller_owner_reference",
            "actor": None,
            "target": f"{child_kind}:{child_name}",
            "target_namespace": item.get("namespace"),
            "status": "unresolved",
            "missing_evidence": missing,
            "conditions": [
                "Controller ownership requires one exact controller=true ownerReference.",
            ],
            "evidence_refs": evidence_refs,
            "confirmation_status": "not_confirmed",
        })
        recommendations.append({
            "recommendation_id": gap_id,
            "evidence_gap_id": gap_id,
            "source_domain": "kubernetes_controller_ownership",
            "source_ref": f"kubernetes://{cluster_id}/assessment",
            "reason": (
                f"The controller relationship for {child_kind}/{child_name} is {status}; "
                "the assessment withheld the relationship instead of inferring ownership."
            ),
            "target": f"kubernetes://{cluster_id}/{child_kind}:{child_name}",
            "missing_data": missing,
            "objective": "Resolve Kubernetes controller ownership evidence",
            "tool": "kubernetes-evidence-review",
            "command": (
                "No command generated. Collect the missing owner object and exact "
                "controller-reference evidence through the approved read-only workflow."
            ),
            "tool_executable": False,
            "tool_selection_reason": "This is an evidence review, not an executable adapter.",
            "tool_constraints": [
                "Do not infer ownership from labels or matching names.",
                "Do not promote ambiguous owner references to Attack Graph edges.",
                "Do not treat controller ownership as proof of causation or compromise.",
            ],
            "expected_evidence": (
                "A unique owner object with matching UID, kind, name and namespace, "
                "plus an acyclic controller chain."
            ),
            "priority": "medium",
            "status": "suggested",
            "next_action": (
                "Collect the missing owner object/reference evidence and rerun the "
                "assessment; retain the unresolved relationship as a gap."
            ),
        })
        ownership_gaps += 1

    # Temporal evidence is planned as a separate gap class. It must not be
    # conflated with static RBAC capability or used to infer causation.
    temporal_gaps = 0
    controller = analysis.get("controller_analysis") or {}
    for chain in controller.get("chains", []):
        if not isinstance(chain, dict):
            continue
        missing = {
            value for value in chain.get("missing_audit_objects", [])
            if isinstance(value, str) and value.strip()
        }
        sequence_assessment = chain.get("sequence_assessment")
        if sequence_assessment == "audit_sequence_not_monotonic":
            missing.add(
                "a monotonic ResponseComplete event sequence for the exact owner UID chain"
            )
        if not missing:
            continue
        missing = sorted(missing)
        chain_id = _stable_id(
            f"{cluster_id}|controller-chain|{chain.get('workload_uid')}|"
            f"{chain.get('pod_uid')}|{sequence_assessment}"
        )
        gaps.append({
            "gap_id": chain_id,
            "cluster_id": cluster_id,
            "gap_type": "kubernetes_controller_runtime_correlation",
            "domain": "kubernetes_controller_runtime",
            "source_type": "kubernetes_assessment",
            "source_ref": f"kubernetes://{cluster_id}/assessment",
            "subject_refs": [
                str(value) for value in (
                    chain.get("workload_uid"), chain.get("pod_uid"),
                    chain.get("intermediate_uid"),
                ) if value
            ],
            "path_kind": "controller_audit_chain",
            "actor": None,
            "target": f"Pod:{chain.get('pod_name') or '*'}",
            "target_namespace": chain.get("namespace"),
            "status": "unresolved",
            "missing_evidence": missing,
            "conditions": [],
            "evidence_refs": {
                "workload_uid": chain.get("workload_uid"),
                "pod_uid": chain.get("pod_uid"),
                "intermediate_uid": chain.get("intermediate_uid"),
                "sequence_assessment": sequence_assessment,
                "audit_event_ids": chain.get("audit_event_ids", []),
            },
            "confirmation_status": "not_confirmed",
        })
        recommendations.append({
            "recommendation_id": chain_id,
            "evidence_gap_id": chain_id,
            "source_domain": "kubernetes_controller_runtime",
            "source_ref": f"kubernetes://{cluster_id}/assessment",
            "reason": (
                (
                    "Kubernetes audit and ownerReference observations do not establish "
                    "controller causation or runtime access; required evidence is missing."
                    if sequence_assessment != "audit_sequence_not_monotonic"
                    else (
                        "The exact-UID Kubernetes audit events are not ordered consistently "
                        "with the owner chain; temporal correlation is inconclusive."
                    )
                )
            ),
            "target": f"kubernetes://{cluster_id}/Pod:{chain.get('pod_name') or '*'}",
            "missing_data": missing,
            "objective": "Resolve Kubernetes controller-to-runtime evidence gaps",
            "tool": "kubernetes-evidence-review",
            "command": (
                "No command generated. Collect the missing controller, admission, "
                "and runtime observations through the approved assessment workflow."
            ),
            "tool_executable": False,
            "tool_selection_reason": "No command adapter is selected for this evidence review.",
            "tool_constraints": [
                "Audit event ordering is not causal proof.",
                "A non-monotonic event sequence must remain inconclusive.",
                "Do not infer controller identity from audit usernames.",
                "Do not create Attack Graph edges from temporal correlation alone.",
            ],
            "expected_evidence": (
                (
                    "Explicit controller reconciliation and runtime observations with "
                    "object UID and source provenance."
                    if sequence_assessment != "audit_sequence_not_monotonic"
                    else (
                        "A reconciled audit sequence with exact object UIDs and source "
                        "provenance, or an explanation for the observed ordering."
                    )
                )
            ),
            "priority": "medium",
            "status": "suggested",
            "next_action": (
                "Obtain the missing evidence and rerun the Kubernetes assessment; "
                "keep unresolved links as hypotheses."
            ),
        })
        temporal_gaps += 1

    gaps.sort(key=lambda item: item["gap_id"])
    recommendations.sort(key=lambda item: item["recommendation_id"])
    recommendations = [
        FollowUpRecommendation(**item).model_dump(mode="json")
        for item in recommendations
    ]
    truncated = max(0, len(gaps) - _MAX_PLANNER_GAPS)
    gaps = gaps[:_MAX_PLANNER_GAPS]
    recommendations = recommendations[:_MAX_PLANNER_GAPS]

    canonical_gaps: list[dict[str, Any]] = []
    for gap in gaps:
        canonical = EvidenceGapRecord(
            gap_id=gap["gap_id"],
            domain=gap["domain"],
            source_type=gap["source_type"],
            source_ref=gap["source_ref"],
            gap_type=gap["gap_type"],
            subject_refs=gap["subject_refs"],
            status="unresolved",
            required_evidence=gap["missing_evidence"],
            conditions=gap["conditions"],
            provenance={
                "cluster_id": cluster_id,
                "evidence_refs": gap["evidence_refs"],
            },
        ).model_dump(mode="json")
        canonical_gaps.append({**canonical, **gap})

    raw_rbac_path_count = len(raw_paths)
    controller_chain_count = len(controller.get("chains", []))
    coverage_dimensions = []
    coverage_inputs = [
        ("kubernetes_rbac", raw_rbac_path_count),
        ("kubernetes_controller_runtime", controller_chain_count),
    ]
    if "controller_ownership_analysis" in analysis:
        coverage_inputs.insert(
            1,
            (
                "kubernetes_controller_ownership",
                int(ownership.get("controller_reference_count", 0)),
            ),
        )
    for domain, evidence_count in coverage_inputs:
        gap_count = sum(item["domain"] == domain for item in canonical_gaps)
        coverage_dimensions.append(CoverageDimension(
            domain=domain,
            status=(
                "partial" if evidence_count == 0
                else "assessed_with_gaps" if gap_count
                else "assessed"
            ),
            evidence_record_count=evidence_count,
            unresolved_gap_count=gap_count,
            notes=[
                "Coverage is limited to objects and relationships present in "
                "the supplied snapshots.",
                "An assessed dimension does not imply exhaustive Kubernetes testing.",
            ],
        ))
    overall_status = (
        "not_assessed" if not coverage_dimensions
        else "partial" if any(item.status == "partial" for item in coverage_dimensions)
        else "assessed_with_gaps" if canonical_gaps
        else "assessed"
    )
    coverage = CoverageSummary(
        dimensions=coverage_dimensions,
        overall_status=overall_status,
        assessed_domains=[item.domain for item in coverage_dimensions],
        domains_with_gaps=[
            item.domain for item in coverage_dimensions if item.unresolved_gap_count
        ],
        interpretation=(
            "Coverage summarizes only the evidence represented in this Kubernetes "
            "assessment. It does not imply exhaustive cluster coverage, effective "
            "authorization, exploitability, or confirmation."
        ),
    )
    return {
        "planner": "deterministic_kubernetes_follow_up",
        "planner_version": "1.1",
        "cluster_id": cluster_id,
        "gap_count": len(gaps),
        "recommendation_count": len(recommendations),
        "temporal_gap_count": temporal_gaps,
        "ownership_gap_count": ownership_gaps,
        "truncated_gap_count": truncated,
        "evidence_gaps": canonical_gaps,
        "coverage": coverage.model_dump(mode="json"),
        "recommendations": recommendations,
        "execution": {
            "commands_generated": False,
            "tasks_created": False,
            "actions_executed": False,
        },
        "confirmation_status": "not_confirmed",
        "findings_created": False,
        "attack_graph_edges_created": False,
        "interpretation": (
            "Recommendations are deterministic evidence requests only. They are not "
            "commands, authorization decisions, or proof of exploitability. Normal "
            "Scope, impact, operating-mode, approval, audit, and task controls apply "
            "if an operator later creates a task. No hypothesis is promoted or written "
            "to the Attack Graph by this planner."
        ),
    }
