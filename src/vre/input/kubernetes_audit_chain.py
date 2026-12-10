"""UID- and audit-backed Kubernetes controller-chain correlation.

Reports temporal/structural evidence only; it never attributes an API request
to a controller based on username or proves that one operation caused another.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from vre.input.kubernetes import (
    KubernetesAuditCorrelation,
    KubernetesAuditEvent,
    KubernetesInventory,
    KubernetesWorkloadTemplateChange,
    _aware_utc,
)

_MAX_CHAIN_DEPTH = 16
_KIND_RESOURCE = {
    "Deployment": ("apps", "deployments"),
    "StatefulSet": ("apps", "statefulsets"),
    "DaemonSet": ("apps", "daemonsets"),
    "ReplicaSet": ("apps", "replicasets"),
    "Job": ("batch", "jobs"),
    "CronJob": ("batch", "cronjobs"),
    "Pod": ("", "pods"),
}
_INTERMEDIATE_KINDS = {"ReplicaSet", "Job"}
_WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}


@dataclass(frozen=True)
class KubernetesControllerAuditChain:
    """One explicit ownerReference chain and its exact-UID audit sequence."""

    cluster_id: str
    workload_uid: str
    workload_kind: str
    workload_name: str
    pod_uid: str
    pod_name: str
    namespace: str | None
    object_chain: tuple[str, ...]
    audit_event_ids: tuple[str, ...]
    actor_usernames: tuple[str, ...]
    sequence_assessment: str
    missing_audit_objects: tuple[str, ...]
    controller_identity_verified: bool = False
    causal_link_established: bool = False


def correlate_kubernetes_controller_audit_chains(
    changes: tuple[KubernetesWorkloadTemplateChange, ...],
    workload_audit_correlations: tuple[KubernetesAuditCorrelation, ...],
    previous_inventory: KubernetesInventory,
    inventory: KubernetesInventory,
    events: tuple[KubernetesAuditEvent, ...],
    *,
    cluster_id: str,
    previous_captured_at: datetime,
    current_captured_at: datetime,
) -> tuple[KubernetesControllerAuditChain, ...]:
    """Join changed workload → intermediate controller → Pod by exact UID.

    Only ResponseComplete 2xx events inside the explicit capture window are
    eligible. Intermediate objects are limited to ReplicaSet and Job.
    """
    if previous_inventory.cluster_id != cluster_id or inventory.cluster_id != cluster_id:
        raise ValueError("Kubernetes inventories must belong to the selected cluster.")
    if any(change.cluster_id != cluster_id for change in changes):
        raise ValueError("Kubernetes workload changes must belong to the selected cluster.")
    if any(item.cluster_id != cluster_id for item in workload_audit_correlations):
        raise ValueError("Kubernetes audit correlations must belong to the selected cluster.")
    start = _aware_utc(previous_captured_at, "previous_captured_at")
    end = _aware_utc(current_captured_at, "current_captured_at")
    if end <= start:
        raise ValueError("current_captured_at must be later than previous_captured_at.")

    changes_by_uid = {item.workload_uid: item for item in changes}
    successful_parent_ids: dict[str, set[str]] = {}
    for item in workload_audit_correlations:
        change = changes_by_uid.get(item.workload_uid)
        if change is None or (
            item.workload_kind != change.workload_kind
            or item.workload_name != change.workload_name
            or item.namespace != change.namespace
            or item.change_kind != change.change_kind
        ):
            raise ValueError("Workload audit correlations must match selected changes.")
        stamp = datetime.fromisoformat(item.event_timestamp.replace("Z", "+00:00"))
        if (
            item.identity_match == "uid"
            and item.temporal_match
            and item.event_outcome == "successful_api_response"
            and item.response_code is not None
            and 200 <= item.response_code < 300
            and start <= stamp.astimezone(UTC) <= end
            and item.audit_id
        ):
            successful_parent_ids.setdefault(item.workload_uid, set()).add(item.audit_id)

    objects = {item.uid: item for item in inventory.objects}
    successful_events: dict[str, list[KubernetesAuditEvent]] = {}
    for event in events:
        if (
            event.stage != "ResponseComplete"
            or event.response_code is None
            or not 200 <= event.response_code < 300
            or not event.uid
        ):
            continue
        stamp = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))
        if start <= stamp.astimezone(UTC) <= end:
            successful_events.setdefault(event.uid, []).append(event)

    previous_pod_uids = {
        item.uid for item in previous_inventory.objects if item.kind == "Pod"
    }
    results: list[KubernetesControllerAuditChain] = []
    for pod in (
        item for item in inventory.objects
        if item.kind == "Pod" and item.uid not in previous_pod_uids
    ):
        reverse_chain = [pod]
        current = pod
        visited = {pod.uid}
        for _ in range(_MAX_CHAIN_DEPTH):
            controllers = [
                ref for ref in current.owner_references
                if ref.get("controller") == "true"
            ]
            if len(controllers) != 1:
                break
            ref = controllers[0]
            owner = objects.get(ref.get("uid", ""))
            if (
                owner is None
                or owner.uid in visited
                or owner.kind != ref.get("kind")
                or owner.namespace != current.namespace
            ):
                break
            visited.add(owner.uid)
            reverse_chain.append(owner)
            current = owner

        changed_ancestors = [
            item for item in reversed(reverse_chain)
            if item.kind in _WORKLOAD_KINDS and item.uid in changes_by_uid
        ]
        if not changed_ancestors:
            continue
        # Prefer the highest changed ancestor in this explicit chain (e.g. CronJob
        # over its generated Job); if only the Job changed, the Job is the root.
        workload = changed_ancestors[0]
        change = changes_by_uid[workload.uid]
        if (
            change.workload_kind != workload.kind
            or change.workload_name != workload.name
            or change.namespace != workload.namespace
        ):
            continue
        root_index = reverse_chain.index(workload)
        chain = list(reversed(reverse_chain[:root_index + 1]))
        missing: list[str] = []
        expected_events: list[list[KubernetesAuditEvent]] = []
        parent_ids = successful_parent_ids.get(workload.uid, set())
        parent_events = [
            event for event in events
            if event.audit_id in parent_ids and event.uid == workload.uid
        ]
        if parent_events:
            expected_events.append(parent_events)
        else:
            missing.append(f"{workload.kind}/{workload.name}")

        for child in chain[1:]:
            if child.kind not in _INTERMEDIATE_KINDS | {"Pod"}:
                continue
            group, resource = _KIND_RESOURCE[child.kind]
            matching = [
                event for event in successful_events.get(child.uid, [])
                if event.api_group == group
                and event.resource == resource
                and event.subresource is None
                and event.verb == "create"
                and event.namespace == child.namespace
                and event.name == child.name
            ]
            if matching:
                expected_events.append(matching)
            else:
                missing.append(f"{child.kind}/{child.name}")

        selected = [
            min(
                matched,
                key=lambda event: (
                    datetime.fromisoformat(
                        event.timestamp.replace("Z", "+00:00")
                    ).astimezone(UTC),
                    event.audit_id or "",
                ),
            )
            for matched in expected_events
        ]
        stamps = [
            datetime.fromisoformat(event.timestamp.replace("Z", "+00:00")).astimezone(UTC)
            for event in selected
        ]
        if missing:
            assessment = "incomplete_audit_sequence"
        elif any(left > right for left, right in zip(stamps, stamps[1:], strict=False)):
            assessment = "audit_sequence_not_monotonic"
        else:
            assessment = "exact_uid_audit_sequence_temporally_compatible"
        results.append(KubernetesControllerAuditChain(
            cluster_id=cluster_id,
            workload_uid=workload.uid,
            workload_kind=workload.kind,
            workload_name=workload.name,
            pod_uid=pod.uid,
            pod_name=pod.name,
            namespace=pod.namespace,
            object_chain=tuple(
                f"{item.kind}/{item.name}[{item.uid}]" for item in chain
            ),
            audit_event_ids=tuple(event.audit_id or "" for event in selected),
            actor_usernames=tuple(event.username or "<unknown>" for event in selected),
            sequence_assessment=assessment,
            missing_audit_objects=tuple(missing),
        ))
    results.sort(key=lambda item: (item.workload_uid, item.pod_uid))
    return tuple(results)
