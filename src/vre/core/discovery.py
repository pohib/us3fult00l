"""Deterministic initial-entry-point discovery over the Core operation registry."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from vre.core.operations import list_core_operations

# Translate normalized starting asset types to the vocabulary declared by the
# existing Core operation registry. This module deliberately owns no operations.
_ENTRY_POINT_ALIASES: dict[str, tuple[str, ...]] = {
    "ip_address": ("ip", "network_target"),
    "network": ("cidr", "network_target"),
    "hostname": ("hostname",),
    "domain": ("domain", "hostname"),
    "url": ("web_url",),
    "application": ("web_url",),
    "web_api": ("web_url", "openapi_schema", "graphql_schema"),
    "openapi_schema": ("openapi_schema",),
    "graphql_schema": ("graphql_schema",),
    "source_repository": ("source_repository",),
    "source_archive": ("source_archive",),
    "source_file": ("source_file",),
    "sbom_document": ("sbom",),
    "mobile": ("mobile_package", "mobile_device"),
    "mobile_application": ("mobile_package", "mobile_device"),
    "mobile_device": ("mobile_device", "mobile_package"),
    "wifi": ("wifi_capture", "wireless_inventory"),
    "wireless": ("wireless_inventory", "wifi_capture"),
    "bluetooth": ("bluetooth_capture", "wireless_inventory"),
    "wireless_access_point": ("wireless_inventory", "wifi_capture"),
    "endpoint": ("endpoint_inventory", "host_configuration"),
    "linux_host": ("endpoint_inventory", "host_configuration"),
    "windows_host": ("endpoint_inventory", "host_configuration"),
    "cloud": ("cloud_inventory", "cloud_account_inventory"),
    "cloud_account": ("cloud_account_inventory", "cloud_inventory"),
    "cloud_resource": ("cloud_inventory", "cloud_account_inventory"),
    "container": ("docker_container", "docker_image", "oci_image", "container_runtime"),
    "container_instance": ("docker_container", "container_runtime"),
    "container_image": ("docker_image", "oci_image"),
    "container_runtime": ("docker_container", "container_runtime"),
    "oci_image": ("oci_image", "docker_image"),
    "database": ("database_inventory", "database_schema"),
    "database_instance": ("database_inventory", "database_schema"),
    "iot": ("iot_inventory", "firmware_inventory"),
    "iot_device": ("iot_inventory", "firmware_inventory"),
    "firmware": ("firmware_inventory", "iot_inventory"),
    "firmware_image": ("firmware_inventory", "iot_inventory"),
    "network_appliance": ("network_appliance_inventory", "appliance_configuration"),
    "k8s_cluster": ("kubernetes_cluster", "kubernetes_inventory"),
    "k8s_node": ("kubernetes_inventory",),
    "k8s_namespace": ("kubernetes_inventory",),
    "k8s_workload": ("kubernetes_inventory",),
    "k8s_pod": ("kubernetes_inventory",),
    "k8s_service": ("kubernetes_inventory",),
    "manual": (),
    "manual_evidence": (),
    "unknown": (),
}

_ENTRY_POINT_DOMAINS: dict[str, str] = {
    "ip_address": "network", "network": "network",
    "hostname": "network", "domain": "network",
    "url": "web_api", "application": "web_api", "web_api": "web_api",
    "openapi_schema": "web_api", "graphql_schema": "web_api",
    "source_repository": "source_code", "source_archive": "source_code",
    "source_file": "source_code", "sbom_document": "source_code",
    "mobile": "mobile", "mobile_application": "mobile", "mobile_device": "mobile",
    "wifi": "wireless", "wireless": "wireless", "bluetooth": "wireless",
    "wireless_access_point": "wireless",
    "endpoint": "endpoint", "linux_host": "endpoint", "windows_host": "endpoint",
    "cloud": "cloud", "cloud_account": "cloud", "cloud_resource": "cloud",
    "container": "containers", "container_instance": "containers",
    "container_image": "containers", "container_runtime": "containers",
    "oci_image": "containers",
    "database": "database", "database_instance": "database",
    "iot": "iot_firmware", "iot_device": "iot_firmware",
    "firmware": "iot_firmware", "firmware_image": "iot_firmware",
    "network_appliance": "network_appliance",
    "k8s_cluster": "containers", "k8s_node": "containers",
    "k8s_namespace": "containers", "k8s_workload": "containers",
    "k8s_pod": "containers", "k8s_service": "containers",
    "manual": "manual", "manual_evidence": "manual",
    "unknown": "unknown",
}

_VALID_PROFILES = frozenset({"black_box", "gray_box", "white_box", "hybrid"})


def preferred_entry_point_for_asset(
    asset_type: str,
    matched_entry_points: Sequence[str],
    declared_entry_points: Sequence[str] = (),
) -> str:
    """Choose the most specific declared entry point for one asset type."""
    matched = set(matched_entry_points)
    if not matched:
        return ""
    aliases = _ENTRY_POINT_ALIASES.get(asset_type.strip().lower(), ())
    for value in aliases:
        if value in matched:
            return value
    if asset_type.strip().lower() not in _ENTRY_POINT_ALIASES:
        return sorted(matched)[0]
    for value in declared_entry_points:
        if value in matched:
            return value
    return sorted(matched)[0]


def describe_operation_prerequisites(
    operation: Mapping[str, object],
) -> dict[str, list[dict[str, object]]]:
    """Project declared operation prerequisites into operator-facing requests.

    This is metadata only: it identifies what the Planner must collect or
    verify, without treating caller claims as trusted Evidence.
    """
    required_inputs: list[dict[str, object]] = []
    required_evidence: list[dict[str, object]] = []
    for prerequisite in operation.get("prerequisites", ()):
        if not isinstance(prerequisite, Mapping):
            continue
        kind = str(prerequisite.get("kind") or "")
        item = {
            "key": str(prerequisite.get("key") or ""),
            "description": str(prerequisite.get("description") or ""),
        }
        if kind == "input":
            item["asset_types"] = list(prerequisite.get("asset_types") or ())
            required_inputs.append(item)
        elif kind == "evidence":
            item["providers"] = list(prerequisite.get("providers") or ())
            required_evidence.append(item)
    return {
        "required_inputs": required_inputs,
        "required_evidence": required_evidence,
        "expected_evidence": [
            str(key) for key in operation.get("expected_evidence", ())
        ],
    }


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

    recognized = normalized_type in _ENTRY_POINT_ALIASES
    tokens = _ENTRY_POINT_ALIASES.get(normalized_type, (normalized_type,))
    domain = _ENTRY_POINT_DOMAINS.get(normalized_type)
    operations = registry if registry is not None else tuple(list_core_operations())
    candidates: list[dict[str, object]] = []
    for operation in operations:
        operation_entry_points = tuple(operation.get("entry_points", ()))
        matched = sorted(set(tokens).intersection(operation_entry_points))
        if not matched:
            continue
        profiles = tuple(operation.get("assessment_profiles", ()))
        compatible = profile in profiles
        prerequisites = describe_operation_prerequisites(operation)
        candidates.append({
            "operation_id": operation.get("operation_id"),
            "title": operation.get("title"),
            "domain": operation.get("domain"),
            "phase": operation.get("phase"),
            "matched_entry_points": matched,
            **prerequisites,
            "operator_input_requests": [
                {"kind": "input", **item}
                for item in prerequisites["required_inputs"]
            ],
            "evidence_requests": [
                {"kind": "evidence", **item}
                for item in prerequisites["required_evidence"]
            ],
            "status": "candidate" if compatible else "profile_incompatible",
            "assessment_profile": profile,
            "summary": str(operation.get("summary") or ""),
            "operator_evidence_only": operation.get("operator_evidence_only") is True,
            "automatic_execution": False,
        })

    candidates.sort(
        key=lambda item: (
            str(item.get("domain") or ""),
            str(item.get("phase") or ""),
            str(item.get("operation_id") or ""),
        )
    )
    status = (
        "candidates" if candidates
        else "unknown_entry_point" if normalized_type == "unknown"
        else "recognized_no_operations" if recognized
        else "unsupported_entry_point"
    )
    limitations = [
        "Candidates are derived from declared Core operation metadata.",
        "Inspect prerequisites with the Core Planner before preparing work.",
        "Scope and action policy must be evaluated independently.",
        "No task is created and no tool is executed.",
    ]
    if status == "recognized_no_operations":
        limitations.append(
            "The entry-point domain is recognized, but no matching domain-specific "
            "Core operation is currently registered; use manual evidence import or "
            "the available global catalog without implying executable coverage."
        )
    return {
        "status": status,
        "entry_point_type": normalized_type,
        "entry_point_domain": domain,
        "entry_point_recognized": recognized,
        "entry_point_tokens": list(tokens),
        "assessment_profile": profile,
        "candidates": candidates,
        "automatic_execution": False,
        "authorization": "not_evaluated",
        "limitations": limitations,
    }
