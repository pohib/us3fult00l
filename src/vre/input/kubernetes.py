"""Kubernetes API inventory parser with explicit cluster identity and provenance."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from vre.core.exceptions import ScanParseError

_MAX_INPUT_CHARS = 8_000_000
_MAX_OBJECTS = 20_000
_MAX_CONTAINERS = 256
_UID_PATTERN = re.compile(r"^[0-9a-fA-F-]{36}$")
_SENSITIVE = re.compile(
    r"(?:secret|token|password|credential|private|api[_-]?key|authorization|auth)",
    re.IGNORECASE,
)
_SUPPORTED_KINDS = {
    "Node", "Namespace", "Deployment", "StatefulSet", "DaemonSet", "Job",
    "CronJob", "ReplicaSet", "Pod", "Service", "EndpointSlice",
    "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount",
}
_WORKLOAD_KINDS = {
    "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet",
}


class KubernetesContainerReference(BaseModel):
    """Selected container configuration and runtime identity; never environment values."""

    name: str
    image: str | None = None
    image_id: str | None = None
    container_id: str | None = None
    ready: bool | None = None
    restart_count: int | None = None
    ports: list[dict[str, object]] = Field(default_factory=list)
    security_context: dict[str, object] = Field(default_factory=dict)


class KubernetesInventoryItem(BaseModel):
    """One supported Kubernetes API object."""

    kind: str
    uid: str
    name: str
    namespace: str | None = None
    resource_version: str | None = None
    created_at: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    owner_references: list[dict[str, str]] = Field(default_factory=list)
    spec: dict[str, object] = Field(default_factory=dict)
    containers: list[KubernetesContainerReference] = Field(default_factory=list)
    selector: dict[str, str] = Field(default_factory=dict)
    endpoint_service_name: str | None = None
    endpoint_pod_uids: list[str] = Field(default_factory=list)
    rbac_rules: list[dict[str, object]] = Field(default_factory=list)
    rbac_subjects: list[dict[str, str]] = Field(default_factory=list)
    role_ref: dict[str, str] = Field(default_factory=dict)


class KubernetesInventory(BaseModel):
    """Bounded Kubernetes inventory and original source provenance."""

    cluster_id: str
    cluster_name: str | None = None
    source_sha256: str
    source_content: str = Field(exclude=True, repr=False)
    objects: list[KubernetesInventoryItem]
    warnings: list[str] = Field(default_factory=list)


def resolve_kubernetes_controller_owner_chains(
    inventory: KubernetesInventory,
    fallback: KubernetesInventory | None = None,
) -> dict[str, tuple[KubernetesInventoryItem, ...]]:
    """Resolve unambiguous controller chains for imported objects by immutable identity.

    Only a single ownerReference marked controller=true is followed at each hop.
    UID, kind, name and namespace must match. Ambiguous references, missing owners,
    duplicate UIDs, cycles and chains deeper than 16 are not resolved.
    """
    if fallback is not None and fallback.cluster_id != inventory.cluster_id:
        raise ValueError(
            "Kubernetes controller-chain inventories must belong to the same cluster."
        )

    objects_by_uid: dict[str, KubernetesInventoryItem] = {}
    duplicate_uids: set[str] = set()
    for item in inventory.objects:
        if item.uid in objects_by_uid:
            duplicate_uids.add(item.uid)
        else:
            objects_by_uid[item.uid] = item
    for uid in duplicate_uids:
        objects_by_uid.pop(uid, None)
    if fallback is not None:
        for item in fallback.objects:
            if item.uid not in objects_by_uid and item.uid not in duplicate_uids:
                objects_by_uid[item.uid] = item

    parent_by_child: dict[str, KubernetesInventoryItem] = {}
    for child in objects_by_uid.values():
        controllers = [
            reference for reference in child.owner_references
            if reference.get("controller") == "true"
        ]
        if len(controllers) != 1:
            continue
        reference = controllers[0]
        owner = objects_by_uid.get(reference.get("uid", ""))
        if (
            owner is None
            or owner.uid == child.uid
            or owner.kind != reference.get("kind")
            or owner.name != reference.get("name")
            or owner.namespace != child.namespace
        ):
            continue
        parent_by_child[child.uid] = owner

    chains: dict[str, tuple[KubernetesInventoryItem, ...]] = {}
    for child in inventory.objects:
        if child.uid in duplicate_uids:
            continue
        current_uid = child.uid
        visited = {child.uid}
        owners: list[KubernetesInventoryItem] = []
        invalid = False
        for _ in range(16):
            owner = parent_by_child.get(current_uid)
            if owner is None:
                break
            if owner.uid in visited:
                invalid = True
                break
            visited.add(owner.uid)
            owners.append(owner)
            current_uid = owner.uid
        else:
            if current_uid in parent_by_child:
                invalid = True
        if not invalid:
            chains[child.uid] = tuple(owners)
    return chains



def analyze_kubernetes_controller_ownership(
    inventory: KubernetesInventory,
    fallback: KubernetesInventory | None = None,
) -> dict[str, object]:
    """Explain which ownerReferences resolve and why ambiguous links are withheld."""
    chains = resolve_kubernetes_controller_owner_chains(inventory, fallback)
    objects_by_uid: dict[str, KubernetesInventoryItem] = {}
    duplicate_uids: set[str] = set()
    for item in inventory.objects:
        if item.uid in objects_by_uid:
            duplicate_uids.add(item.uid)
        else:
            objects_by_uid[item.uid] = item
    for uid in duplicate_uids:
        objects_by_uid.pop(uid, None)
    if fallback is not None:
        for item in fallback.objects:
            if item.uid not in objects_by_uid and item.uid not in duplicate_uids:
                objects_by_uid[item.uid] = item

    rows: list[dict[str, object]] = []
    counts: dict[str, int] = {}
    for child in inventory.objects:
        references = child.owner_references
        if not references:
            continue
        controllers = [
            reference for reference in references
            if reference.get("controller") == "true"
        ]
        owner = None
        if not controllers:
            status = "non_controller_references_only"
        elif len(controllers) > 1:
            status = "ambiguous_controller_references"
        else:
            reference = controllers[0]
            owner_uid = reference.get("uid", "")
            owner = objects_by_uid.get(owner_uid)
            if owner is None:
                status = (
                    "ambiguous_owner_uid" if owner_uid in duplicate_uids
                    else "owner_not_found"
                )
            elif (
                owner.kind != reference.get("kind")
                or owner.name != reference.get("name")
                or owner.namespace != child.namespace
            ):
                status = "owner_identity_mismatch"
            elif child.uid not in chains:
                status = "controller_chain_invalid"
            else:
                status = "resolved"
        counts[status] = counts.get(status, 0) + 1
        rows.append({
            "child_uid": child.uid,
            "child_kind": child.kind,
            "child_name": child.name,
            "namespace": child.namespace,
            "status": status,
            "owner_reference_count": len(references),
            "controller_reference_count": len(controllers),
            "controller_owner_uid": owner.uid if owner is not None else None,
            "controller_owner_kind": owner.kind if owner is not None else None,
            "controller_owner_name": owner.name if owner is not None else None,
        })

    unresolved_statuses = {
        "ambiguous_controller_references",
        "ambiguous_owner_uid",
        "owner_not_found",
        "owner_identity_mismatch",
        "controller_chain_invalid",
    }
    return {
        "object_count": len(rows),
        "owner_reference_count": sum(len(item.owner_references) for item in inventory.objects),
        "controller_reference_count": sum(
            sum(reference.get("controller") == "true" for reference in item.owner_references)
            for item in inventory.objects
        ),
        "resolved_controller_count": counts.get("resolved", 0),
        "ambiguous_controller_count": sum(
            counts.get(status, 0)
            for status in ("ambiguous_controller_references", "ambiguous_owner_uid")
        ),
        "unresolved_controller_count": sum(
            counts.get(status, 0) for status in unresolved_statuses
        ),
        "non_controller_only_count": counts.get("non_controller_references_only", 0),
        "counts_by_status": dict(sorted(counts.items())),
        "items": rows,
        "interpretation": (
            "Only a single controller=true ownerReference whose UID, kind, name and "
            "namespace match an imported object is resolved. Non-controller references "
            "are informational; ambiguous or incomplete controller links are withheld."
        ),
    }

def resolve_kubernetes_pod_controller_chains(
    inventory: KubernetesInventory,
    fallback: KubernetesInventory | None = None,
) -> dict[str, tuple[KubernetesInventoryItem, ...]]:
    """Resolve each Pod's unambiguous controller chain by immutable UID."""
    chains = resolve_kubernetes_controller_owner_chains(inventory, fallback)
    return {
        item.uid: chains.get(item.uid, ())
        for item in inventory.objects if item.kind == "Pod"
    }


_MAX_AUDIT_INPUT_CHARS = 8_000_000
_MAX_AUDIT_EVENTS = 20_000
_MAX_ADMISSION_WEBHOOK_ANNOTATIONS = 256
_MAX_ADMISSION_WEBHOOK_ANNOTATION_VALUE = 4_096
_ADMISSION_MUTATION_ANNOTATION = re.compile(
    r"^mutation\.webhook\.admission\.k8s\.io/round_(\d+)_index_(\d+)$"
)
_AUDIT_WORKLOAD_RESOURCES = {
    ("apps", "deployments"): "Deployment",
    ("apps", "statefulsets"): "StatefulSet",
    ("apps", "daemonsets"): "DaemonSet",
    ("apps", "replicasets"): "ReplicaSet",
    ("batch", "jobs"): "Job",
    ("batch", "cronjobs"): "CronJob",
}


@dataclass(frozen=True)
class KubernetesAdmissionWebhookObservation:
    """Allowlisted webhook invocation metadata; never contains a patch payload."""

    round_index: int
    order_index: int
    configuration: str
    webhook: str
    mutated: bool


@dataclass(frozen=True)
class KubernetesAuditEvent:
    """Secret-minimized Kubernetes audit event fields relevant to workload changes."""

    admission_webhooks: tuple[KubernetesAdmissionWebhookObservation, ...]
    audit_id: str | None
    stage: str
    timestamp: str
    verb: str
    username: str | None
    api_group: str
    api_version: str | None
    resource: str
    subresource: str | None
    namespace: str | None
    name: str | None
    uid: str | None
    response_code: int | None


@dataclass(frozen=True)
class KubernetesAuditCorrelation:
    """An audit event candidate matching a workload snapshot change."""

    cluster_id: str
    workload_uid: str
    workload_kind: str
    workload_name: str
    namespace: str | None
    change_kind: str
    audit_id: str | None
    event_timestamp: str
    verb: str
    username: str | None
    response_code: int | None
    identity_match: str
    event_outcome: str
    temporal_match: bool
    admission_webhooks: tuple[KubernetesAdmissionWebhookObservation, ...] = ()
    causal_link_established: bool = False


def _audit_timestamp(value: Any) -> str | None:
    raw = _text(value, 64)
    if raw is None:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC).isoformat()


def parse_kubernetes_audit_events_json(text: str) -> tuple[KubernetesAuditEvent, ...]:
    """Parse Kubernetes audit logs while excluding request/response bodies and IP data."""
    if not isinstance(text, str) or not text.strip():
        raise ScanParseError("Kubernetes audit input must be non-empty text.")
    if len(text) > _MAX_AUDIT_INPUT_CHARS:
        raise ScanParseError("Kubernetes audit input exceeds the 8,000,000-character limit.")
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Kubernetes audit JSON: {exc}") from exc
    inherited_api_version = (
        _text(payload.get("apiVersion"), 64) if isinstance(payload, dict) else None
    )
    is_event_list = isinstance(payload, dict) and payload.get("kind") == "EventList"
    if is_event_list:
        raw_events = payload.get("items")
    elif isinstance(payload, list):
        raw_events = payload
    elif isinstance(payload, dict):
        # Validate dict payloads in the per-event path so malformed kind/version
        # values receive the same precise diagnostic as malformed EventList items.
        raw_events = [payload]
    else:
        raise ScanParseError("Kubernetes audit input must be an Event, EventList, or event array.")
    if (
        not isinstance(raw_events, list)
        or not raw_events
        or len(raw_events) > _MAX_AUDIT_EVENTS
    ):
        raise ScanParseError("Kubernetes audit input must contain between 1 and 20,000 events.")

    events: list[KubernetesAuditEvent] = []
    for index, raw in enumerate(raw_events):
        valid_event_kind = isinstance(raw, dict) and (
            raw.get("kind") == "Event"
            or (is_event_list and raw.get("kind") is None)
        )
        if (
            not isinstance(raw, dict)
            or not valid_event_kind
            or (raw.get("apiVersion") or inherited_api_version) not in {
                "audit.k8s.io/v1", "audit.k8s.io/v1beta1"
            }
        ):
            raise ScanParseError(
                f"Kubernetes audit event {index} must use audit.k8s.io/v1 or v1beta1."
            )
        timestamp = _audit_timestamp(
            raw.get("stageTimestamp") or raw.get("requestReceivedTimestamp")
        )
        stage = _text(raw.get("stage"), 64)
        verb = _text(raw.get("verb"), 64)
        reference = _mapping(raw.get("objectRef"))
        resource = _text(reference.get("resource"), 128)
        if timestamp is None or stage is None or verb is None or resource is None:
            raise ScanParseError(
                f"Kubernetes audit event {index} is missing stage, timestamp, "
                "verb, or objectRef.resource."
            )
        api_group = _text(reference.get("apiGroup"), 256) or ""
        api_version = _text(reference.get("apiVersion"), 64)
        raw_uid = reference.get("uid")
        uid = _uid(raw_uid)
        if raw_uid is not None and uid is None:
            raise ScanParseError(
                f"Kubernetes audit event {index} has an invalid objectRef.uid."
            )
        response = _mapping(raw.get("responseStatus"))
        response_code = response.get("code")
        if isinstance(response_code, bool) or not isinstance(response_code, int):
            response_code = None
        user = _mapping(raw.get("user"))
        username = _text(user.get("username"), 256)
        admission_webhooks: list[KubernetesAdmissionWebhookObservation] = []
        annotations = _mapping(raw.get("annotations"))
        for annotation_key, annotation_value in annotations.items():
            if not isinstance(annotation_key, str):
                continue
            match = _ADMISSION_MUTATION_ANNOTATION.fullmatch(annotation_key)
            if match is None:
                # In particular, patch.webhook.admission.k8s.io annotations can
                # contain base64/JSON patches and are deliberately never retained.
                continue
            if len(annotation_key) > 256 or any(
                len(index_value) > 6 for index_value in match.groups()
            ):
                raise ScanParseError(
                    f"Kubernetes audit event {index} has an oversized admission webhook key."
                )
            if len(admission_webhooks) >= _MAX_ADMISSION_WEBHOOK_ANNOTATIONS:
                raise ScanParseError(
                    f"Kubernetes audit event {index} exceeds the admission webhook "
                    "annotation limit."
                )
            if (
                not isinstance(annotation_value, str)
                or len(annotation_value) > _MAX_ADMISSION_WEBHOOK_ANNOTATION_VALUE
            ):
                raise ScanParseError(
                    f"Kubernetes audit event {index} has an invalid admission webhook annotation."
                )
            try:
                webhook_data = json.loads(annotation_value)
            except json.JSONDecodeError as exc:
                raise ScanParseError(
                    f"Kubernetes audit event {index} has malformed admission webhook metadata."
                ) from exc
            if not isinstance(webhook_data, dict):
                raise ScanParseError(
                    f"Kubernetes audit event {index} has malformed admission webhook metadata."
                )
            configuration = _text(webhook_data.get("configuration"), 256)
            webhook = _text(webhook_data.get("webhook"), 256)
            mutated = webhook_data.get("mutated")
            if configuration is None or webhook is None or not isinstance(mutated, bool):
                raise ScanParseError(
                    f"Kubernetes audit event {index} has incomplete admission webhook metadata."
                )
            admission_webhooks.append(KubernetesAdmissionWebhookObservation(
                round_index=int(match.group(1)),
                order_index=int(match.group(2)),
                configuration=configuration,
                webhook=webhook,
                mutated=mutated,
            ))
        admission_webhooks.sort(key=lambda item: (item.round_index, item.order_index))
        events.append(KubernetesAuditEvent(
            admission_webhooks=tuple(admission_webhooks),
            audit_id=_text(raw.get("auditID"), 128),
            stage=stage,
            timestamp=timestamp,
            verb=verb.lower(),
            username=username,
            api_group=api_group,
            api_version=api_version,
            resource=resource,
            subresource=_text(reference.get("subresource"), 128),
            namespace=_text(reference.get("namespace"), 256),
            name=_text(reference.get("name"), 256),
            uid=uid,
            response_code=response_code,
        ))
    return tuple(events)


def correlate_kubernetes_audit_events(
    changes: tuple[KubernetesWorkloadTemplateChange, ...],
    events: tuple[KubernetesAuditEvent, ...],
    *,
    cluster_id: str,
    previous_captured_at: datetime,
    current_captured_at: datetime,
) -> tuple[KubernetesAuditCorrelation, ...]:
    """Match successful workload API audit events to snapshot changes.

    A matching audit event is corroborating evidence, not proof that the event caused
    the observed template difference or that admission/controller reconciliation succeeded.
    """
    normalized_cluster_id = _text(cluster_id, 256)
    if normalized_cluster_id is None:
        raise ValueError("An explicit Kubernetes cluster_id is required.")
    previous_time = _aware_utc(previous_captured_at, "previous_captured_at")
    current_time = _aware_utc(current_captured_at, "current_captured_at")
    if current_time <= previous_time:
        raise ValueError("current_captured_at must be later than previous_captured_at.")
    if any(change.cluster_id != normalized_cluster_id for change in changes):
        raise ValueError("Kubernetes workload changes must belong to the selected cluster.")

    matched: list[KubernetesAuditCorrelation] = []
    expected_verbs = {
        "added": {"create"},
        "modified": {"update", "patch"},
        "removed": {"delete", "deletecollection"},
    }
    for change in changes:
        resource_key = next(
            (
                key for key, kind in _AUDIT_WORKLOAD_RESOURCES.items()
                if kind == change.workload_kind
            ),
            None,
        )
        if resource_key is None:
            continue
        for event in events:
            if (
                event.api_group != resource_key[0]
                or event.resource != resource_key[1]
                or event.subresource is not None
                or event.namespace != change.namespace
                or event.name != change.workload_name
                or event.verb not in expected_verbs.get(change.change_kind, set())
            ):
                continue
            event_time = datetime.fromisoformat(event.timestamp)
            temporal_match = previous_time <= event_time <= current_time
            if event.stage != "ResponseComplete":
                outcome = "stage_not_response_complete"
            elif event.response_code is None:
                outcome = "response_code_unknown"
            elif 200 <= event.response_code < 300:
                outcome = "successful_api_response"
            else:
                outcome = "api_request_not_successful"
            if event.uid and event.uid == change.workload_uid:
                identity_match = "uid"
            elif event.uid and event.uid != change.workload_uid:
                identity_match = "uid_mismatch"
            else:
                identity_match = "namespace_name_only"
            matched.append(KubernetesAuditCorrelation(
                cluster_id=normalized_cluster_id,
                workload_uid=change.workload_uid,
                workload_kind=change.workload_kind,
                workload_name=change.workload_name,
                namespace=change.namespace,
                change_kind=change.change_kind,
                audit_id=event.audit_id,
                event_timestamp=event.timestamp,
                verb=event.verb,
                username=event.username,
                response_code=event.response_code,
                identity_match=identity_match,
                event_outcome=outcome,
                temporal_match=temporal_match,
                admission_webhooks=event.admission_webhooks,
            ))
    matched.sort(
        key=lambda item: (
            item.event_timestamp, item.workload_uid, item.audit_id or ""
        )
    )
    return tuple(matched)


@dataclass(frozen=True)
class KubernetesWorkloadTemplateChange:
    """Snapshot-to-snapshot template difference; not proof of mutation causality."""

    cluster_id: str
    workload_uid: str
    workload_kind: str
    workload_name: str
    namespace: str | None
    change_kind: str
    previous_resource_version: str | None
    current_resource_version: str | None
    previous_fingerprint: str | None
    current_fingerprint: str | None
    changed_fields: tuple[str, ...]


_WORKLOAD_TEMPLATE_FIELDS = (
    "template_service_account_name",
    "template_automount_service_account_token",
    "template_security_context",
    "template_host_network",
    "template_host_pid",
    "template_host_ipc",
    "template_labels",
    "template_containers",
)


def _workload_template_projection(
    item: KubernetesInventoryItem,
) -> dict[str, object]:
    """Project only normalized Pod-template fields suitable for comparison."""
    projection: dict[str, object] = {}
    for field in _WORKLOAD_TEMPLATE_FIELDS:
        if field in item.spec:
            projection[field] = item.spec[field]
    return projection


def _template_fingerprint(projection: dict[str, object]) -> str:
    payload = json.dumps(
        projection, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def diff_kubernetes_workload_templates(
    previous: KubernetesInventory,
    current: KubernetesInventory,
) -> tuple[KubernetesWorkloadTemplateChange, ...]:
    """Compare two snapshots by stable workload UID and normalized Pod-template fields.

    The function reports inventory differences only. It does not infer who changed a
    workload, whether an API mutation was accepted, or whether a controller reconciled it.
    """
    if previous.cluster_id != current.cluster_id:
        raise ValueError("Kubernetes workload snapshots must belong to the same cluster.")

    previous_items = {
        item.uid: item for item in previous.objects if item.kind in _WORKLOAD_KINDS
    }
    current_items = {
        item.uid: item for item in current.objects if item.kind in _WORKLOAD_KINDS
    }
    changes: list[KubernetesWorkloadTemplateChange] = []
    for uid in sorted(previous_items.keys() | current_items.keys()):
        old = previous_items.get(uid)
        new = current_items.get(uid)
        if old is None and new is not None:
            projection = _workload_template_projection(new)
            changes.append(KubernetesWorkloadTemplateChange(
                cluster_id=current.cluster_id,
                workload_uid=uid,
                workload_kind=new.kind,
                workload_name=new.name,
                namespace=new.namespace,
                change_kind="added",
                previous_resource_version=None,
                current_resource_version=new.resource_version,
                previous_fingerprint=None,
                current_fingerprint=_template_fingerprint(projection),
                changed_fields=tuple(sorted(projection)),
            ))
            continue
        if new is None and old is not None:
            projection = _workload_template_projection(old)
            changes.append(KubernetesWorkloadTemplateChange(
                cluster_id=previous.cluster_id,
                workload_uid=uid,
                workload_kind=old.kind,
                workload_name=old.name,
                namespace=old.namespace,
                change_kind="removed",
                previous_resource_version=old.resource_version,
                current_resource_version=None,
                previous_fingerprint=_template_fingerprint(projection),
                current_fingerprint=None,
                changed_fields=tuple(sorted(projection)),
            ))
            continue
        if old is None or new is None:
            continue
        old_projection = _workload_template_projection(old)
        new_projection = _workload_template_projection(new)
        changed = tuple(sorted(
            field for field in old_projection.keys() | new_projection.keys()
            if old_projection.get(field) != new_projection.get(field)
            or (field in old_projection) != (field in new_projection)
        ))
        if not changed:
            continue
        changes.append(KubernetesWorkloadTemplateChange(
            cluster_id=current.cluster_id,
            workload_uid=uid,
            workload_kind=new.kind,
            workload_name=new.name,
            namespace=new.namespace,
            change_kind="modified",
            previous_resource_version=old.resource_version,
            current_resource_version=new.resource_version,
            previous_fingerprint=_template_fingerprint(old_projection),
            current_fingerprint=_template_fingerprint(new_projection),
            changed_fields=changed,
        ))
    return tuple(changes)


@dataclass(frozen=True)
class KubernetesWorkloadRuntimeCorrelation:
    """Snapshot comparison plus owner- and time-bounded Pod observations."""

    cluster_id: str
    workload_uid: str
    workload_kind: str
    workload_name: str
    namespace: str | None
    change_kind: str
    previous_snapshot_captured_at: str
    current_snapshot_captured_at: str
    previous_pod_uids: tuple[str, ...]
    current_pod_uids: tuple[str, ...]
    newly_observed_pod_uids: tuple[str, ...]
    retained_pod_uids: tuple[str, ...]
    no_longer_observed_pod_uids: tuple[str, ...]
    pod_creation_timing: tuple[str, ...]
    current_pod_service_account_refs: tuple[str, ...]
    runtime_service_account_comparisons: tuple[str, ...]
    temporal_assessment: str
    matching_audit_event_count: int = 0
    successful_uid_audit_event_ids: tuple[str, ...] = ()
    successful_uid_audit_webhook_observations: tuple[
        tuple[str, int, int, str, str, bool], ...
    ] = ()
    pod_audit_sequence_assessments: tuple[str, ...] = ()
    causal_link_established: bool = False


def _aware_utc(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be a timezone-aware datetime.")
    return value.astimezone(UTC)


def _pod_owners_by_workload(
    inventory: KubernetesInventory,
    fallback: KubernetesInventory,
) -> dict[str, dict[str, KubernetesInventoryItem]]:
    """Resolve controller-owner chains by immutable UID, never by names or labels."""
    result: dict[str, dict[str, KubernetesInventoryItem]] = {}
    chains = resolve_kubernetes_pod_controller_chains(inventory, fallback)
    for pod in (item for item in inventory.objects if item.kind == "Pod"):
        for owner in chains.get(pod.uid, ()):
            if owner.kind in _WORKLOAD_KINDS:
                result.setdefault(owner.uid, {})[pod.uid] = pod
    return result


def correlate_kubernetes_workload_changes(
    previous: KubernetesInventory,
    current: KubernetesInventory,
    changes: tuple[KubernetesWorkloadTemplateChange, ...] | None = None,
    *,
    previous_captured_at: datetime,
    current_captured_at: datetime,
    audit_correlations: tuple[KubernetesAuditCorrelation, ...] = (),
) -> tuple[KubernetesWorkloadRuntimeCorrelation, ...]:
    """Correlate changed workload snapshots with explicit Pod owner chains.

    Capture times are supplied by the collector/operator; object resourceVersion values
    are never interpreted as timestamps. Pod creation inside the observation window is
    temporally compatible with a workload change, but cannot establish causation because
    the exact mutation time, admission decision, and controller reconciliation are absent.
    """
    if previous.cluster_id != current.cluster_id:
        raise ValueError("Kubernetes workload snapshots must belong to the same cluster.")
    previous_time = _aware_utc(previous_captured_at, "previous_captured_at")
    current_time = _aware_utc(current_captured_at, "current_captured_at")
    if current_time <= previous_time:
        raise ValueError("current_captured_at must be later than previous_captured_at.")

    selected_changes = (
        diff_kubernetes_workload_templates(previous, current)
        if changes is None else changes
    )
    if any(change.cluster_id != previous.cluster_id for change in selected_changes):
        raise ValueError("Kubernetes workload changes must belong to the selected cluster.")
    if any(item.cluster_id != previous.cluster_id for item in audit_correlations):
        raise ValueError("Kubernetes audit correlations must belong to the selected cluster.")
    changes_by_uid = {change.workload_uid: change for change in selected_changes}
    audit_by_workload: dict[str, list[KubernetesAuditCorrelation]] = {}
    for item in audit_correlations:
        if _audit_timestamp(item.event_timestamp) is None:
            raise ValueError("Kubernetes audit correlation timestamps must be timezone-aware.")
        change = changes_by_uid.get(item.workload_uid)
        if (
            change is None
            or item.workload_kind != change.workload_kind
            or item.workload_name != change.workload_name
            or item.namespace != change.namespace
            or item.change_kind != change.change_kind
        ):
            raise ValueError(
                "Kubernetes audit correlations must match a selected workload change."
            )
        audit_by_workload.setdefault(item.workload_uid, []).append(item)
    previous_pods = _pod_owners_by_workload(previous, current)
    current_pods = _pod_owners_by_workload(current, previous)
    previous_workloads = {
        item.uid: item for item in previous.objects if item.kind in _WORKLOAD_KINDS
    }
    current_workloads = {
        item.uid: item for item in current.objects if item.kind in _WORKLOAD_KINDS
    }
    correlations: list[KubernetesWorkloadRuntimeCorrelation] = []

    for change in selected_changes:
        old_by_uid = previous_pods.get(change.workload_uid, {})
        new_by_uid = current_pods.get(change.workload_uid, {})
        old_uids = set(old_by_uid)
        new_uids = set(new_by_uid)
        newly_observed = sorted(new_uids - old_uids)
        timing: list[str] = []
        service_accounts: list[str] = []
        identity_comparisons: list[str] = []
        workload = current_workloads.get(change.workload_uid) or previous_workloads.get(
            change.workload_uid
        )
        desired_service_account = (
            workload.spec.get("template_service_account_name") if workload else None
        )

        timing_categories: set[str] = set()
        for pod_uid in newly_observed:
            pod = new_by_uid[pod_uid]
            created_at = None
            if pod.created_at:
                try:
                    parsed = datetime.fromisoformat(pod.created_at.replace("Z", "+00:00"))
                    if parsed.tzinfo is not None and parsed.utcoffset() is not None:
                        created_at = parsed.astimezone(UTC)
                except ValueError:
                    created_at = None
            if created_at is None:
                category = "creation_time_unknown"
            elif created_at <= previous_time:
                category = "created_at_or_before_previous_capture"
            elif created_at <= current_time:
                category = "created_within_observation_window"
            else:
                category = "creation_timestamp_after_current_capture"
            timing_categories.add(category)
            timing.append(f"{pod_uid}={category}")

        for pod_uid in sorted(new_uids):
            pod = new_by_uid[pod_uid]
            service_account = pod.spec.get("serviceAccountName")
            if isinstance(service_account, str) and service_account:
                reference = f"{pod.namespace or '<unknown>'}/{service_account}"
                service_accounts.append(f"{pod_uid}={reference}")
            else:
                service_accounts.append(f"{pod_uid}=<not-present-in-snapshot>")
            if isinstance(desired_service_account, str) and desired_service_account:
                if isinstance(service_account, str) and service_account:
                    comparison = (
                        "matches" if service_account == desired_service_account else "differs"
                    )
                else:
                    comparison = "unknown"
                identity_comparisons.append(f"{pod_uid}={comparison}")
            else:
                identity_comparisons.append(f"{pod_uid}=template_identity_unknown")

        if not newly_observed:
            assessment = "no_new_owned_pods_observed"
        elif timing_categories == {"created_within_observation_window"}:
            assessment = "created_within_window_order_ambiguous"
        elif timing_categories == {"created_at_or_before_previous_capture"}:
            assessment = "newly_observed_pods_predate_previous_capture"
        elif timing_categories == {"creation_timestamp_after_current_capture"}:
            assessment = "creation_timestamp_after_snapshot_capture"
        elif "creation_time_unknown" in timing_categories:
            assessment = "creation_time_incomplete"
        else:
            assessment = "mixed_creation_timing"

        workload_audit = audit_by_workload.get(change.workload_uid, [])
        successful_uid_audit = sorted(
            (
                item for item in workload_audit
                if item.identity_match == "uid"
                and item.temporal_match
                and item.event_outcome == "successful_api_response"
                and item.response_code is not None
                and 200 <= item.response_code < 300
            ),
            key=lambda item: (item.event_timestamp, item.audit_id or ""),
        )
        successful_audit_times = [
            datetime.fromisoformat(item.event_timestamp)
            for item in successful_uid_audit
        ]
        webhook_observations = tuple(
            (
                item.audit_id or "",
                observation.round_index,
                observation.order_index,
                observation.configuration,
                observation.webhook,
                observation.mutated,
            )
            for item in successful_uid_audit
            for observation in item.admission_webhooks
        )
        pod_audit_sequences: list[str] = []
        for pod_uid in newly_observed:
            pod = new_by_uid[pod_uid]
            created_at = None
            if pod.created_at:
                try:
                    parsed = datetime.fromisoformat(pod.created_at.replace("Z", "+00:00"))
                    if parsed.tzinfo is not None and parsed.utcoffset() is not None:
                        created_at = parsed.astimezone(UTC)
                except ValueError:
                    created_at = None
            if created_at is None:
                sequence = "pod_creation_time_unknown"
            elif not successful_audit_times:
                sequence = "no_successful_uid_matched_audit_response"
            elif any(
                audit_time < created_at <= current_time
                for audit_time in successful_audit_times
            ):
                sequence = "successful_uid_matched_audit_response_precedes_pod_creation"
            elif any(audit_time == created_at for audit_time in successful_audit_times):
                sequence = "audit_response_and_pod_creation_same_timestamp_order_unknown"
            elif created_at < min(successful_audit_times):
                sequence = "pod_predates_all_successful_uid_matched_audit_responses"
            else:
                sequence = "pod_creation_after_current_capture"
            pod_audit_sequences.append(f"{pod_uid}={sequence}")

        correlations.append(KubernetesWorkloadRuntimeCorrelation(
            cluster_id=change.cluster_id,
            workload_uid=change.workload_uid,
            workload_kind=change.workload_kind,
            workload_name=change.workload_name,
            namespace=change.namespace,
            change_kind=change.change_kind,
            previous_snapshot_captured_at=previous_time.isoformat(),
            current_snapshot_captured_at=current_time.isoformat(),
            previous_pod_uids=tuple(sorted(old_uids)),
            current_pod_uids=tuple(sorted(new_uids)),
            newly_observed_pod_uids=tuple(newly_observed),
            retained_pod_uids=tuple(sorted(old_uids & new_uids)),
            no_longer_observed_pod_uids=tuple(sorted(old_uids - new_uids)),
            pod_creation_timing=tuple(timing),
            current_pod_service_account_refs=tuple(service_accounts),
            runtime_service_account_comparisons=tuple(identity_comparisons),
            temporal_assessment=assessment,
            matching_audit_event_count=len(workload_audit),
            successful_uid_audit_event_ids=tuple(
                item.audit_id or "<missing-audit-id>" for item in successful_uid_audit
            ),
            successful_uid_audit_webhook_observations=webhook_observations,
            pod_audit_sequence_assessments=tuple(pod_audit_sequences),
        ))
    return tuple(correlations)


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 4096) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    return candidate[:limit] if candidate else None


def _safe_map(value: Any, limit: int = 256) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_key, raw_value in list(_mapping(value).items())[:limit]:
        key = _text(raw_key, 256)
        if key is None:
            continue
        if _SENSITIVE.search(key):
            result[key] = "[REDACTED]"
            continue
        candidate = _text(raw_value, 2048)
        if candidate is not None:
            result[key] = candidate
    return result


def _uid(value: Any) -> str | None:
    candidate = _text(value, 64)
    if candidate is None or not _UID_PATTERN.fullmatch(candidate):
        return None
    try:
        return str(uuid.UUID(candidate))
    except ValueError:
        return None


def _owners(value: Any) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    if not isinstance(value, list):
        return result
    for raw in value[:32]:
        item = _mapping(raw)
        uid = _uid(item.get("uid"))
        kind = _text(item.get("kind"), 64)
        name = _text(item.get("name"), 256)
        if uid and kind and name:
            result.append({
                "uid": uid,
                "kind": kind,
                "name": name,
                "controller": str(item.get("controller") is True).lower(),
            })
    return result


def _ports(value: Any) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    if not isinstance(value, list):
        return result
    for raw in value[:64]:
        item = _mapping(raw)
        port = item.get("containerPort")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            continue
        entry: dict[str, object] = {"container_port": port}
        for source, target in (
            ("protocol", "protocol"), ("name", "name"), ("hostPort", "host_port")
        ):
            candidate = _text(item.get(source), 64)
            if candidate:
                entry[target] = candidate
        result.append(entry)
    return result


def _security_context(value: Any) -> dict[str, object]:
    source = _mapping(value)
    result: dict[str, object] = {}
    for key in (
        "privileged", "allowPrivilegeEscalation", "readOnlyRootFilesystem",
        "runAsNonRoot", "runAsUser", "runAsGroup",
    ):
        candidate = source.get(key)
        if isinstance(candidate, (bool, int)):
            result[key] = candidate
    capabilities = _mapping(source.get("capabilities"))
    for field in ("add", "drop"):
        values = capabilities.get(field)
        if isinstance(values, list):
            result[f"capabilities_{field}"] = [
                item[:64] for item in values[:64] if isinstance(item, str)
            ]
    return result


def _containers(spec: dict[str, Any], status: dict[str, Any]) -> list[KubernetesContainerReference]:
    status_by_name: dict[str, dict[str, Any]] = {}
    for field in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses"):
        values = status.get(field)
        if isinstance(values, list):
            for raw in values[:_MAX_CONTAINERS]:
                item = _mapping(raw)
                name = _text(item.get("name"), 256)
                if name:
                    status_by_name[name] = item
    result: list[KubernetesContainerReference] = []
    for field in ("containers", "initContainers", "ephemeralContainers"):
        values = spec.get(field)
        if not isinstance(values, list):
            continue
        for raw in values[:_MAX_CONTAINERS - len(result)]:
            item = _mapping(raw)
            name = _text(item.get("name"), 256)
            if not name:
                continue
            runtime = status_by_name.get(name, {})
            restart = runtime.get("restartCount")
            result.append(KubernetesContainerReference(
                name=name,
                image=_text(item.get("image"), 1024),
                image_id=_text(runtime.get("imageID"), 2048),
                container_id=_text(runtime.get("containerID"), 2048),
                ready=runtime.get("ready") if isinstance(runtime.get("ready"), bool) else None,
                restart_count=(
                    restart if isinstance(restart, int) and not isinstance(restart, bool)
                    and restart >= 0 else None
                ),
                ports=_ports(item.get("ports")),
                security_context=_security_context(item.get("securityContext")),
            ))
    return result


def _pod_spec(spec: dict[str, Any]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key in (
        "nodeName", "serviceAccountName", "hostNetwork", "hostPID", "hostIPC",
        "automountServiceAccountToken",
    ):
        value = spec.get(key)
        if isinstance(value, (str, bool)):
            result[key] = value
    result["security_context"] = _security_context(spec.get("securityContext"))
    return result


def _workload_spec(kind: str, spec: dict[str, Any]) -> tuple[dict[str, object], dict[str, str]]:
    result: dict[str, object] = {}
    for key in ("replicas", "completions", "parallelism", "backoffLimit", "suspend"):
        value = spec.get(key)
        if isinstance(value, (int, bool)):
            result[key] = value
    selector = _safe_map(_mapping(spec.get("selector")).get("matchLabels"))
    template = _mapping(spec.get("template"))
    template_spec = _mapping(template.get("spec"))
    if kind == "CronJob":
        job_template = _mapping(spec.get("jobTemplate"))
        template = _mapping(_mapping(job_template.get("spec")).get("template"))
        template_spec = _mapping(template.get("spec"))
        schedule = _text(spec.get("schedule"), 128)
        if schedule:
            result["schedule"] = schedule
        selector = {}
    template_metadata = _mapping(template.get("metadata"))
    template_labels = _safe_map(template_metadata.get("labels"))
    if template_labels:
        result["template_labels"] = template_labels
    service_account_name = _text(template_spec.get("serviceAccountName"), 256)
    if service_account_name:
        result["template_service_account_name"] = service_account_name
    automount = template_spec.get("automountServiceAccountToken")
    if isinstance(automount, bool):
        result["template_automount_service_account_token"] = automount
    for source, target in (
        ("hostNetwork", "template_host_network"),
        ("hostPID", "template_host_pid"),
        ("hostIPC", "template_host_ipc"),
    ):
        value = template_spec.get(source)
        if isinstance(value, bool):
            result[target] = value
    pod_security_context = _security_context(template_spec.get("securityContext"))
    if pod_security_context:
        result["template_security_context"] = pod_security_context
    containers = _containers(template_spec, {})
    if containers:
        result["template_containers"] = [
            item.model_dump(mode="json") for item in containers
        ]
    return result, selector


def _node_spec(status: dict[str, Any]) -> dict[str, object]:
    info = _mapping(status.get("nodeInfo"))
    result: dict[str, object] = {}
    for key in (
        "architecture", "operatingSystem", "osImage", "kernelVersion",
        "kubeletVersion", "containerRuntimeVersion",
    ):
        candidate = _text(info.get(key), 256)
        if candidate:
            result[key] = candidate
    addresses: list[dict[str, str]] = []
    values = status.get("addresses")
    if isinstance(values, list):
        for raw in values[:32]:
            item = _mapping(raw)
            kind = _text(item.get("type"), 64)
            address = _text(item.get("address"), 256)
            if kind in {"InternalIP", "ExternalIP", "Hostname"} and address:
                addresses.append({"type": kind, "address": address})
    result["addresses"] = addresses
    return result


def _service_spec(spec: dict[str, Any]) -> tuple[dict[str, object], dict[str, str]]:
    selector = _safe_map(spec.get("selector"))
    ports: list[dict[str, object]] = []
    values = spec.get("ports")
    if isinstance(values, list):
        for raw in values[:64]:
            item = _mapping(raw)
            port = item.get("port")
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                continue
            entry: dict[str, object] = {"port": port}
            for key in ("protocol", "name", "targetPort", "nodePort"):
                value = item.get(key)
                if isinstance(value, (str, int)) and not isinstance(value, bool):
                    entry[key] = value
            ports.append(entry)
    result: dict[str, object] = {"ports": ports}
    for key in ("type", "externalTrafficPolicy", "internalTrafficPolicy", "ipFamilyPolicy"):
        candidate = _text(spec.get(key), 64)
        if candidate:
            result[key] = candidate
    cluster_ip = _text(spec.get("clusterIP"), 128)
    if cluster_ip and cluster_ip != "None":
        result["cluster_ip"] = cluster_ip
    external_ips = spec.get("externalIPs")
    if isinstance(external_ips, list):
        result["external_ips"] = [
            item[:128] for item in external_ips[:32] if isinstance(item, str)
        ]
    return result, selector


def _rbac_rules(value: Any) -> list[dict[str, object]]:
    """Retain bounded Kubernetes policy rules without copying arbitrary API fields."""
    result: list[dict[str, object]] = []
    if not isinstance(value, list):
        return result
    for raw in value[:256]:
        rule = _mapping(raw)
        normalized: dict[str, object] = {}
        for field in ("apiGroups", "resources", "resourceNames", "verbs", "nonResourceURLs"):
            values = rule.get(field)
            if isinstance(values, list):
                normalized[field] = [
                    item[:256] for item in values[:128]
                    if isinstance(item, str) and (item or field == "apiGroups")
                ]
        if normalized:
            result.append(normalized)
    return result


def _rbac_subjects(value: Any) -> list[dict[str, str]]:
    """Normalize binding subjects; never retain token or credential material."""
    result: list[dict[str, str]] = []
    if not isinstance(value, list):
        return result
    for raw in value[:128]:
        subject = _mapping(raw)
        kind = _text(subject.get("kind"), 64)
        name = _text(subject.get("name"), 256)
        if kind not in {"User", "Group", "ServiceAccount"} or name is None:
            continue
        entry = {"kind": kind, "name": name}
        namespace = _text(subject.get("namespace"), 256)
        api_group = _text(subject.get("apiGroup"), 256)
        if namespace:
            entry["namespace"] = namespace
        if api_group:
            entry["apiGroup"] = api_group
        result.append(entry)
    return result


def _role_ref(value: Any) -> dict[str, str]:
    reference = _mapping(value)
    kind = _text(reference.get("kind"), 64)
    name = _text(reference.get("name"), 256)
    api_group = _text(reference.get("apiGroup"), 256)
    if kind not in {"Role", "ClusterRole"} or not name or not api_group:
        return {}
    return {"kind": kind, "name": name, "apiGroup": api_group}


def _endpoint_data(raw: dict[str, Any]) -> tuple[str | None, list[str]]:
    labels = _safe_map(_mapping(raw.get("metadata")).get("labels"))
    service_name = _text(labels.get("kubernetes.io/service-name"), 256)
    pod_uids: list[str] = []
    endpoints = raw.get("endpoints")
    if isinstance(endpoints, list):
        for endpoint in endpoints[:4096]:
            target = _mapping(_mapping(endpoint).get("targetRef"))
            if _text(target.get("kind"), 64) != "Pod":
                continue
            uid = _uid(target.get("uid"))
            if uid and uid not in pod_uids:
                pod_uids.append(uid)
    return service_name, pod_uids


def parse_kubernetes_inventory_json(
    text: str, *, cluster_id: str, cluster_name: str | None = None
) -> KubernetesInventory:
    """Parse kubectl/API JSON without inferring cluster identity or storing secrets."""
    normalized_cluster_id = _text(cluster_id, 256)
    if normalized_cluster_id is None:
        raise ScanParseError("An explicit Kubernetes cluster_id is required.")
    normalized_cluster_name = _text(cluster_name, 256)
    if not isinstance(text, str):
        raise ScanParseError("Kubernetes inventory input must be text.")
    if len(text) > _MAX_INPUT_CHARS:
        raise ScanParseError("Kubernetes inventory exceeds the 8,000,000-character limit.")
    if not text.strip():
        raise ScanParseError("Kubernetes inventory input must not be empty.")
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Kubernetes inventory JSON: {exc}") from exc
    if (
        isinstance(payload, dict)
        and isinstance(payload.get("kind"), str)
        and payload["kind"].endswith("List")
    ):
        raw_objects = payload.get("items")
    elif isinstance(payload, list):
        raw_objects = payload
    elif isinstance(payload, dict) and _text(payload.get("kind"), 64):
        raw_objects = [payload]
    else:
        raise ScanParseError("Kubernetes inventory must be an API object, List, or object array.")
    if not isinstance(raw_objects, list) or not raw_objects or len(raw_objects) > _MAX_OBJECTS:
        raise ScanParseError("Kubernetes inventory must contain between 1 and 20,000 API objects.")

    objects: list[KubernetesInventoryItem] = []
    warnings: list[str] = []
    seen_uids: set[str] = set()
    for index, raw in enumerate(raw_objects):
        if not isinstance(raw, dict):
            raise ScanParseError(f"Kubernetes object {index} must be a JSON object.")
        kind = _text(raw.get("kind"), 64)
        if kind not in _SUPPORTED_KINDS:
            warnings.append(f"Unsupported Kubernetes object kind at index {index} was skipped.")
            continue
        metadata = _mapping(raw.get("metadata"))
        uid = _uid(metadata.get("uid"))
        name = _text(metadata.get("name"), 256)
        if uid is None or name is None:
            raise ScanParseError(
                f"Kubernetes {kind} object {index} must have a valid metadata.uid "
                "and metadata.name."
            )
        if uid in seen_uids:
            raise ScanParseError(f"Kubernetes inventory contains duplicate object UID {uid}.")
        seen_uids.add(uid)
        namespace = _text(metadata.get("namespace"), 256)
        if (
            kind not in {"Node", "Namespace", "ClusterRole", "ClusterRoleBinding"}
            and namespace is None
        ):
            raise ScanParseError(f"Kubernetes {kind} {name!r} is missing metadata.namespace.")
        resource_version = _text(metadata.get("resourceVersion"), 128)
        created_at = _text(metadata.get("creationTimestamp"), 64)
        if created_at:
            try:
                parsed_created_at = datetime.fromisoformat(
                    created_at.replace("Z", "+00:00")
                )
                if parsed_created_at.tzinfo is None:
                    raise ValueError("creationTimestamp must include a timezone")
            except ValueError:
                warnings.append(f"Kubernetes {kind} {name} has an invalid creationTimestamp.")
                created_at = None
        labels = _safe_map(metadata.get("labels"))
        owners = _owners(metadata.get("ownerReferences"))
        spec = _mapping(raw.get("spec"))
        status = _mapping(raw.get("status"))
        normalized_spec: dict[str, object] = {}
        containers: list[KubernetesContainerReference] = []
        selector: dict[str, str] = {}
        endpoint_service_name = None
        endpoint_pod_uids: list[str] = []
        # Every inventory object carries the same normalized model shape.
        # Initialize RBAC fields per object so non-RBAC kinds never inherit
        # unbound or stale values from a previous loop iteration.
        rbac_rules: list[dict[str, object]] = []
        rbac_subjects: list[dict[str, str]] = []
        role_ref: dict[str, str] = {}

        if kind == "Node":
            normalized_spec = _node_spec(status)
        elif kind == "Namespace":
            phase = _text(status.get("phase"), 64)
            normalized_spec = {"phase": phase} if phase else {}
        elif kind == "Pod":
            normalized_spec = _pod_spec(spec)
            containers = _containers(spec, status)
            phase = _text(status.get("phase"), 64)
            if phase:
                normalized_spec["phase"] = phase
            conditions = status.get("conditions")
            if isinstance(conditions, list):
                normalized_spec["conditions"] = [
                    {"type": item.get("type"), "status": item.get("status")}
                    for item in conditions[:64]
                    if isinstance(item, dict)
                    and isinstance(item.get("type"), str)
                    and isinstance(item.get("status"), str)
                ]
        elif kind in _WORKLOAD_KINDS:
            normalized_spec, selector = _workload_spec(kind, spec)
            replicas = status.get("replicas")
            ready = status.get("readyReplicas")
            if isinstance(replicas, int) and not isinstance(replicas, bool):
                normalized_spec["observed_replicas"] = replicas
            if isinstance(ready, int) and not isinstance(ready, bool):
                normalized_spec["ready_replicas"] = ready
        elif kind == "Service":
            normalized_spec, selector = _service_spec(spec)
        elif kind == "EndpointSlice":
            endpoint_service_name, endpoint_pod_uids = _endpoint_data(raw)
        elif kind in {"Role", "ClusterRole"}:
            rbac_rules = _rbac_rules(raw.get("rules"))
        elif kind in {"RoleBinding", "ClusterRoleBinding"}:
            rbac_subjects = _rbac_subjects(raw.get("subjects"))
            role_ref = _role_ref(raw.get("roleRef"))
        elif kind == "ServiceAccount":
            # ServiceAccount is a core/v1 resource: these fields are top-level
            # in the API object, unlike Pod fields which live under spec.
            automount = raw.get("automountServiceAccountToken")
            if isinstance(automount, bool):
                normalized_spec["automountServiceAccountToken"] = automount
            pull_secrets = raw.get("imagePullSecrets")
            if isinstance(pull_secrets, list):
                normalized_spec["image_pull_secret_names"] = [
                    name[:256] for entry in pull_secrets[:64]
                    if (name := _text(_mapping(entry).get("name"), 256))
                ]

        objects.append(KubernetesInventoryItem(
            kind=kind,
            uid=uid,
            name=name,
            namespace=namespace,
            resource_version=resource_version,
            created_at=created_at,
            labels=labels,
            owner_references=owners,
            spec=normalized_spec,
            containers=containers,
            selector=selector,
            endpoint_service_name=endpoint_service_name,
            endpoint_pod_uids=endpoint_pod_uids,
            rbac_rules=rbac_rules,
            rbac_subjects=rbac_subjects,
            role_ref=role_ref,
        ))

    if not objects:
        raise ScanParseError("Kubernetes inventory contains no supported Kubernetes objects.")
    return KubernetesInventory(
        cluster_id=normalized_cluster_id,
        cluster_name=normalized_cluster_name,
        source_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        source_content=text,
        objects=objects,
        warnings=warnings,
    )
