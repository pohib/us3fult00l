"""Unified Kubernetes inventory, RBAC, workload-diff and audit analysis."""

from __future__ import annotations

import hashlib
import json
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
from vre.input.kubernetes_rbac import (
    analyze_kubernetes_privilege_paths,
    analyze_kubernetes_rbac,
    summarize_kubernetes_privilege_analysis,
)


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


def _record_fingerprint(record: dict[str, object]) -> str:
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _diff_record_sets(
    previous_records: list[dict[str, object]],
    current_records: list[dict[str, object]],
    *,
    identity_fields: tuple[str, ...],
) -> dict[str, object]:
    def indexed(records: list[dict[str, object]]) -> dict[tuple[object, ...], dict[str, object]]:
        result: dict[tuple[object, ...], dict[str, object]] = {}
        for record in records:
            identity = tuple(record.get(field) for field in identity_fields)
            if identity in result:
                raise ValueError("Kubernetes RBAC snapshot contains duplicate record identity.")
            result[identity] = record
        return result

    previous = indexed(previous_records)
    current = indexed(current_records)
    changes: list[dict[str, object]] = []
    for identity in sorted(set(previous) | set(current), key=repr):
        before = previous.get(identity)
        after = current.get(identity)
        if before is None:
            status = "added"
        elif after is None:
            status = "removed"
        elif _record_fingerprint(before) != _record_fingerprint(after):
            status = "modified"
        else:
            status = "unchanged"
        changes.append({
            "status": status,
            "identity": list(identity),
            "previous": before,
            "current": after,
        })
    counts = {
        status: sum(item["status"] == status for item in changes)
        for status in ("added", "removed", "modified", "unchanged")
    }
    return {
        "previous_count": len(previous_records),
        "current_count": len(current_records),
        "change_count": sum(counts[key] for key in ("added", "removed", "modified")),
        "counts": counts,
        "items": changes,
    }


def diff_kubernetes_rbac_analysis(
    previous_inventory: KubernetesInventory,
    current_inventory: KubernetesInventory,
) -> dict[str, object]:
    """Compare explicit RBAC grants and derived privilege candidates across snapshots."""
    if previous_inventory.cluster_id != current_inventory.cluster_id:
        raise ValueError("Kubernetes RBAC snapshots must belong to the same cluster.")

    previous_grants = analyze_kubernetes_rbac(previous_inventory)
    current_grants = analyze_kubernetes_rbac(current_inventory)
    previous_paths = analyze_kubernetes_privilege_paths(previous_inventory, previous_grants)
    current_paths = analyze_kubernetes_privilege_paths(current_inventory, current_grants)

    grants = _diff_record_sets(
        [asdict(item) for item in previous_grants],
        [asdict(item) for item in current_grants],
        identity_fields=(
            "binding_uid", "subject_kind", "subject_name", "subject_namespace",
            "role_uid", "rule_index",
        ),
    )
    paths = _diff_record_sets(
        [asdict(item) for item in previous_paths],
        [asdict(item) for item in current_paths],
        identity_fields=(
            "path_kind", "actor_kind", "actor_name", "actor_namespace",
            "target_kind", "target_name", "target_namespace", "binding_uid",
            "role_uid", "rule_index", "action_binding_uid", "action_role_uid",
            "action_rule_index", "action_api_group", "action_resource", "action_verb",
            "action_namespace", "action_resource_name",
        ),
    )
    return {
        "analysis_kind": "rbac_snapshot_delta",
        "cluster_id": current_inventory.cluster_id,
        "grants": grants,
        "privilege_paths": paths,
        "interpretation": (
            "Added, removed and modified records describe configuration-derived RBAC "
            "differences only. They do not prove effective authorization, credential "
            "availability, exploitation, or successful privilege escalation."
        ),
        "confirmation_status": "not_confirmed",
        "findings_created": False,
        "attack_graph_edges_created": False,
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
    rbac_analysis["snapshot_delta"] = diff_kubernetes_rbac_analysis(
        previous_inventory, current_inventory
    )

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
