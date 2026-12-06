"""Deterministic follow-up planning for persisted Kubernetes assessment evidence."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any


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
    if analysis.get("findings_created") is not False or analysis.get("attack_graph_edges_created") is not False:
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
            "evidence_gap_id": gap_id,
        })

    # Temporal evidence is planned as a separate gap class. It must not be
    # conflated with static RBAC capability or used to infer causation.
    temporal_gaps = 0
    controller = analysis.get("controller_analysis") or {}
    for chain in controller.get("chains", []):
        if not isinstance(chain, dict):
            continue
        missing = sorted({
            value for value in chain.get("missing_audit_objects", [])
            if isinstance(value, str) and value.strip()
        })
        if not missing:
            continue
        chain_id = _stable_id(
            f"{cluster_id}|controller-chain|{chain.get('workload_uid')}|"
            f"{chain.get('pod_uid')}|{chain.get('intermediate_uid')}"
        )
        gaps.append({
            "gap_id": chain_id,
            "cluster_id": cluster_id,
            "gap_type": "kubernetes_controller_runtime_correlation",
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
            },
            "confirmation_status": "not_confirmed",
        })
        recommendations.append({
            "recommendation_id": chain_id,
            "reason": (
                "Kubernetes audit and ownerReference observations do not establish "
                "controller causation or runtime access; required evidence is missing."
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
                "Do not infer controller identity from audit usernames.",
                "Do not create Attack Graph edges from temporal correlation alone.",
            ],
            "expected_evidence": (
                "Explicit controller reconciliation and runtime observations with "
                "object UID and source provenance."
            ),
            "priority": "medium",
            "status": "suggested",
            "next_action": (
                "Obtain the missing evidence and rerun the Kubernetes assessment; "
                "keep unresolved links as hypotheses."
            ),
            "evidence_gap_id": chain_id,
        })
        temporal_gaps += 1

    gaps.sort(key=lambda item: item["gap_id"])
    recommendations.sort(key=lambda item: item["recommendation_id"])
    truncated = max(0, len(gaps) - _MAX_PLANNER_GAPS)
    gaps = gaps[:_MAX_PLANNER_GAPS]
    recommendations = recommendations[:_MAX_PLANNER_GAPS]
    return {
        "planner": "deterministic_kubernetes_follow_up",
        "planner_version": "1.0",
        "cluster_id": cluster_id,
        "gap_count": len(gaps),
        "recommendation_count": len(recommendations),
        "temporal_gap_count": temporal_gaps,
        "truncated_gap_count": truncated,
        "evidence_gaps": gaps,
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
