"""Unified Kubernetes inventory, RBAC, workload-diff and audit analysis."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime

from vre.input.kubernetes import (
    KubernetesAuditEvent,
    KubernetesInventory,
    correlate_kubernetes_audit_events,
    correlate_kubernetes_workload_changes,
    diff_kubernetes_workload_templates,
)
from vre.input.kubernetes_audit_chain import correlate_kubernetes_controller_audit_chains
from vre.input.kubernetes_rbac import summarize_kubernetes_privilege_analysis


def _inventory_summary(inventory: KubernetesInventory) -> dict[str, object]:
    counts: dict[str, int] = {}
    for item in inventory.objects:
        counts[item.kind] = counts.get(item.kind, 0) + 1
    return {
        "cluster_id": inventory.cluster_id,
        "source_sha256": inventory.source_sha256,
        "object_count": len(inventory.objects),
        "object_counts_by_kind": dict(sorted(counts.items())),
        "warning_count": len(inventory.warnings),
        "warnings": list(inventory.warnings),
    }


def analyze_kubernetes_assessment(
    previous_inventory: KubernetesInventory,
    current_inventory: KubernetesInventory,
    audit_events: tuple[KubernetesAuditEvent, ...],
    *,
    previous_captured_at: datetime,
    current_captured_at: datetime,
) -> dict[str, object]:
    """Build one read-only result from two snapshots, RBAC and audit evidence.

    Static grants and temporal correlations remain hypotheses/evidence records.
    This function never persists findings or Attack Graph edges.
    """
    if previous_inventory.cluster_id != current_inventory.cluster_id:
        raise ValueError("Kubernetes assessment snapshots must belong to the same cluster.")

    cluster_id = current_inventory.cluster_id
    changes = diff_kubernetes_workload_templates(previous_inventory, current_inventory)
    audit_correlations = correlate_kubernetes_audit_events(
        changes,
        audit_events,
        cluster_id=cluster_id,
        previous_captured_at=previous_captured_at,
        current_captured_at=current_captured_at,
    )
    runtime_correlations = correlate_kubernetes_workload_changes(
        previous_inventory,
        current_inventory,
        changes,
        previous_captured_at=previous_captured_at,
        current_captured_at=current_captured_at,
        audit_correlations=audit_correlations,
    )
    controller_chains = correlate_kubernetes_controller_audit_chains(
        changes,
        audit_correlations,
        previous_inventory,
        current_inventory,
        audit_events,
        cluster_id=cluster_id,
        previous_captured_at=previous_captured_at,
        current_captured_at=current_captured_at,
    )
    rbac_analysis = summarize_kubernetes_privilege_analysis(current_inventory)

    return {
        "analysis_type": "kubernetes_inventory_rbac_temporal",
        "cluster_id": cluster_id,
        "capture_window": {
            "previous_captured_at": previous_captured_at.isoformat(),
            "current_captured_at": current_captured_at.isoformat(),
        },
        "inventory": {
            "previous": _inventory_summary(previous_inventory),
            "current": _inventory_summary(current_inventory),
        },
        "rbac_analysis": rbac_analysis,
        "workload_changes": {
            "count": len(changes),
            "items": [asdict(item) for item in changes],
        },
        "audit_analysis": {
            "event_count": len(audit_events),
            "correlation_count": len(audit_correlations),
            "correlations": [
                {
                    **asdict(item),
                    "admission_webhooks": [
                        asdict(observation) for observation in item.admission_webhooks
                    ],
                }
                for item in audit_correlations
            ],
        },
        "runtime_analysis": {
            "correlation_count": len(runtime_correlations),
            "correlations": [asdict(item) for item in runtime_correlations],
        },
        "controller_analysis": {
            "chain_count": len(controller_chains),
            "chains": [asdict(item) for item in controller_chains],
        },
        "interpretation": {
            "rbac": (
                "RBAC grants and privilege paths are configuration-derived candidates; "
                "they do not prove authentication, token possession, effective authorization, "
                "admission acceptance, or successful privilege escalation."
            ),
            "audit": (
                "Only matching object identity, API resource, namespace, operation, "
                "ResponseComplete 2xx outcome and capture-window evidence are correlated. "
                "Audit usernames are descriptive metadata, not controller identity proof."
            ),
            "temporal": (
                "OwnerReference UID chains and event ordering are structural/temporal "
                "corroboration, not proof of causation, controller reconciliation, "
                "or runtime access."
            ),
            "attack_graph": (
                "Only explicit imported inventory relationships are persisted. RBAC paths, "
                "workload deltas, audit correlations and controller chains remain analysis "
                "evidence and are not materialized as confirmed Attack Graph edges."
            ),
        },
        "confirmation_status": "not_confirmed",
        "findings_created": False,
        "attack_graph_edges_created": False,
    }
