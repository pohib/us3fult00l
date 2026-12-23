"""Deterministic operation registry and arbitrary-entry Core planning.

The registry describes analysis capabilities and their evidence dependencies. It
never executes tools, assumes authorization, or marks evidence as confirmed.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from vre.core.operating import (
    StealthStrategy,
    build_stealth_phase_context,
    impact_profile_allows_action,
)
from vre.core.operation_context import evidence_context_binding
from vre.core.scope import ScopeAction


@dataclass(frozen=True)
class OperationPrerequisite:
    """One explicit input/evidence requirement and optional producing operations."""

    kind: str
    key: str
    description: str
    providers: tuple[str, ...] = ()
    asset_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoreOperation:
    """Stable metadata for one selectable Core analysis operation."""

    operation_id: str
    title: str
    domain: str
    phase: str
    entry_points: tuple[str, ...]
    prerequisites: tuple[OperationPrerequisite, ...]
    expected_evidence: tuple[str, ...]
    assessment_profiles: tuple[str, ...] = (
        "black_box",
        "gray_box",
        "white_box",
        "hybrid",
    )
    action_category: ScopeAction = ScopeAction.PASSIVE_COLLECTION
    summary: str = ""

def _manual_intake_operation(
    operation_id: str, title: str, domain: str, phase: str,
    entry_points: tuple[str, ...], asset_types: tuple[str, ...],
    asset_description: str, evidence_description: str,
    expected_evidence: tuple[str, ...], summary: str,
) -> CoreOperation:
    """Declare a domain evidence-intake step without implying an adapter."""
    return CoreOperation(
        operation_id=operation_id, title=title, domain=domain, phase=phase,
        entry_points=entry_points,
        prerequisites=(
            OperationPrerequisite(
                "input", "asset_ref", asset_description, asset_types=asset_types
            ),
            OperationPrerequisite("input", "evidence_ref", evidence_description),
        ),
        expected_evidence=expected_evidence, summary=summary,
    )


def _manual_review_operation(
    operation_id: str, title: str, domain: str, phase: str,
    entry_points: tuple[str, ...], asset_types: tuple[str, ...],
    provider_id: str, evidence_requirements: tuple[tuple[str, str], ...],
    expected_evidence: tuple[str, ...], summary: str,
) -> CoreOperation:
    """Declare a profile-aware review whose evidence comes from its intake step."""
    prerequisites = (
        OperationPrerequisite(
            "input", "asset_ref", "The exact asset represented by the evidence.",
            asset_types=asset_types,
        ),
        *(
            OperationPrerequisite("evidence", key, description, (provider_id,))
            for key, description in evidence_requirements
        ),
    )
    return CoreOperation(
        operation_id=operation_id, title=title, domain=domain, phase=phase,
        entry_points=entry_points, prerequisites=prerequisites,
        assessment_profiles=("gray_box", "white_box", "hybrid"),
        expected_evidence=expected_evidence, summary=summary,
    )



_OPERATIONS: tuple[CoreOperation, ...] = (
    CoreOperation(
        operation_id="network.service_inventory",
        title="Network service inventory",
        domain="network",
        phase="external_reconnaissance",
        entry_points=("network_target", "ip", "cidr", "hostname"),
        prerequisites=(
            OperationPrerequisite(
                "input", "target", "One explicit IP, CIDR, or hostname.",
                asset_types=("ip_address", "hostname", "domain", "host", "network"),
            ),
        ),
        expected_evidence=("network.hosts", "network.services"),
        action_category=ScopeAction.ACTIVE_SCANNING,
        summary=(
            "Prepare a bounded Nmap service inventory; active-scanning impact and "
            "Scope decisions are recorded as advisory assessment metadata."
        ),
    ),
    CoreOperation(
        operation_id="network.subdomain_enumeration",
        title="Passive subdomain enumeration",
        domain="network",
        phase="external_reconnaissance",
        entry_points=("domain", "hostname"),
        prerequisites=(
            OperationPrerequisite(
                "input", "domain", "One explicit root DNS domain.",
                asset_types=("domain", "hostname"),
            ),
        ),
        expected_evidence=("network.subdomains",),
        action_category=ScopeAction.PASSIVE_COLLECTION,
        summary=(
            "Collect passive subdomain observations with Subfinder; results remain "
            "unverified until independently resolved or validated."
        ),
    ),
    CoreOperation(
        operation_id="web.endpoint_inventory",
        title="Web/API endpoint inventory",
        domain="web_api",
        phase="external_reconnaissance",
        entry_points=("web_url", "openapi_schema", "graphql_schema"),
        prerequisites=(
            OperationPrerequisite(
                "input", "base_url", "An explicit application URL or API base URL.",
                asset_types=("url",),
            ),
        ),
        expected_evidence=("web.endpoints", "web.api_surface"),
        action_category=ScopeAction.LOW_IMPACT_DISCOVERY,
        summary="Build an endpoint and API-surface inventory from supplied application context.",
    ),
    CoreOperation(
        operation_id="source.dependency_review",
        title="Source and dependency review",
        domain="source",
        phase="vulnerability_research",
        entry_points=("source_repository", "source_archive", "sbom"),
        prerequisites=(
            OperationPrerequisite(
                "evidence",
                "source.components",
                "A normalized source component or SBOM inventory.",
                ("source.sbom_import",),
            ),
        ),
        expected_evidence=("source.dependencies", "source.advisories"),
        summary="Correlate supplied components with dependency and advisory evidence.",
    ),
    CoreOperation(
        operation_id="source.sbom_import",
        title="Import source/SBOM inventory",
        domain="source",
        phase="external_reconnaissance",
        entry_points=("source_repository", "source_archive", "sbom"),
        prerequisites=(
            OperationPrerequisite(
                "input", "source_ref", "A repository, archive, or SBOM reference.",
                asset_types=("sbom_document",),
            ),
        ),
        expected_evidence=("source.components",),
        summary=(
            "Request or normalize a component inventory; no repository is "
            "accessed automatically."
        ),
    ),
    CoreOperation(
        operation_id="source.code_review",
        title="Source code security review",
        domain="source",
        phase="vulnerability_research",
        entry_points=("source_file", "source_repository", "source_archive"),
        prerequisites=(
            OperationPrerequisite(
                "input",
                "source_ref",
                "The exact report reference for the imported source artifact.",
            ),
            OperationPrerequisite(
                "evidence",
                "source.findings",
                "Normalized, provenance-bound candidate findings from static source analysis.",
            ),
        ),
        expected_evidence=("source.code_findings",),
        summary=(
            "Review deterministic source-code security candidates and their file/line context; "
            "findings remain unconfirmed until independently validated."
        ),
    ),


    # Operator-supplied domain workflows are planning contracts, not adapters.
    _manual_intake_operation(
        "mobile.evidence_intake", "Review supplied mobile application evidence",
        "mobile", "external_reconnaissance", ("mobile_package", "mobile_device"),
        ("mobile_application", "mobile_device", "mobile"),
        "Exact mobile application/device asset reference.",
        "Operator-supplied package, manifest, or assessment export reference.",
        ("mobile.application_metadata", "mobile.permissions", "mobile.components"),
        "Organize supplied mobile evidence; no device interaction or extraction is initiated.",
    ),
    _manual_review_operation(
        "mobile.application_surface_review", "Review mobile component and entry-point exposure",
        "mobile", "vulnerability_research", ("mobile_package", "mobile_device"),
        ("mobile_application", "mobile_device", "mobile"), "mobile.evidence_intake",
        (
            ("mobile.application_metadata", "Normalized package and manifest metadata."),
            ("mobile.permissions", "Declared permissions and exported component metadata."),
        ),
        ("mobile.deep_links", "mobile.exported_components", "mobile.security_controls"),
        "Review mobile entry points and permissions; no exploit execution occurs.",
    ),
    _manual_intake_operation(
        "wireless.evidence_intake", "Review supplied wireless capture and inventory evidence",
        "wireless", "external_reconnaissance",
        ("wifi_capture", "bluetooth_capture", "wireless_inventory"),
        ("wifi", "wireless", "bluetooth", "wireless_access_point"),
        "Exact wireless network, radio, or access-point asset reference.",
        "Operator-supplied capture, configuration export, or inventory reference.",
        ("wireless.observations", "wireless.protocols", "wireless.security_configuration"),
        "Review supplied wireless evidence; no active radio transmission is initiated.",
    ),
    _manual_review_operation(
        "wireless.security_review", "Review wireless authentication and encryption controls",
        "wireless", "vulnerability_research",
        ("wifi_capture", "bluetooth_capture", "wireless_inventory"),
        ("wifi", "wireless", "bluetooth", "wireless_access_point"),
        "wireless.evidence_intake",
        (
            ("wireless.observations", "Timestamped observations and protocol identifiers."),
            ("wireless.security_configuration",
             "Observed authentication and encryption configuration."),
        ),
        ("wireless.authentication_controls", "wireless.encryption_assessment",
         "wireless.coverage_gaps"),
        "Assess supplied wireless evidence; unobserved channels and clients remain unknown.",
    ),
    _manual_intake_operation(
        "endpoint.evidence_intake", "Review supplied endpoint inventory evidence",
        "endpoint", "internal_reconnaissance",
        ("endpoint_inventory", "host_configuration"),
        ("endpoint", "host", "linux_host", "windows_host"),
        "Exact endpoint asset reference.",
        "Operator-supplied OS, software, or security-configuration inventory.",
        ("endpoint.os_inventory", "endpoint.software_inventory", "endpoint.security_controls"),
        "Organize supplied endpoint evidence; no remote shell is launched.",
    ),
    _manual_review_operation(
        "endpoint.privilege_boundary_review", "Review endpoint privilege and security boundaries",
        "endpoint", "privilege_escalation_research",
        ("endpoint_inventory", "host_configuration"),
        ("endpoint", "host", "linux_host", "windows_host"), "endpoint.evidence_intake",
        (
            ("endpoint.os_inventory", "OS edition, release/build, and host identity evidence."),
            ("endpoint.security_controls",
             "Local security policy, service, and privilege configuration."),
        ),
        ("endpoint.privilege_boundaries", "endpoint.security_misconfigurations",
         "endpoint.validation_gaps"),
        "Review privilege boundaries; candidate paths remain hypotheses.",
    ),
    _manual_intake_operation(
        "cloud.evidence_intake", "Review supplied cloud inventory and configuration evidence",
        "cloud", "internal_reconnaissance",
        ("cloud_inventory", "cloud_account_inventory"),
        ("cloud", "cloud_account", "cloud_resource"),
        "Exact cloud account, subscription, or resource reference.",
        "Operator-supplied cloud inventory or configuration export.",
        ("cloud.resources", "cloud.identity_policies", "cloud.network_controls"),
        "Review supplied cloud exports; no provider authentication is performed.",
    ),
    _manual_review_operation(
        "cloud.identity_policy_review", "Review cloud identity and resource policy boundaries",
        "cloud", "privilege_escalation_research",
        ("cloud_inventory", "cloud_account_inventory"),
        ("cloud", "cloud_account", "cloud_resource"), "cloud.evidence_intake",
        (
            ("cloud.resources", "Resource inventory with account and region provenance."),
            ("cloud.identity_policies", "Identity, role, and resource-policy documents."),
        ),
        ("cloud.effective_permissions", "cloud.exposure_paths", "cloud.policy_gaps"),
        "Correlate cloud policies while retaining inherited/effective permission unknowns.",
    ),
    _manual_intake_operation(
        "container.evidence_intake",
        "Review supplied Docker container and image inventory evidence",
        "containers", "internal_reconnaissance",
        ("docker_container", "docker_image", "oci_image", "container_runtime"),
        ("container_instance", "container_runtime", "container_image", "oci_image"),
        "Exact Docker container, image, or OCI artifact asset reference.",
        (
            "Operator-supplied Docker inspect, image inspect, SBOM, or runtime "
            "configuration reference."
        ),
        (
            "container.inventory", "container.runtime_configuration",
            "container.mounts", "container.network_bindings",
            "container.image_metadata", "container.image_components",
        ),
        (
            "Organize supplied Docker/OCI evidence; no daemon connection or "
            "container command is initiated."
        ),
    ),
    _manual_review_operation(
        "container.runtime_security_review",
        "Review Docker container runtime privilege and isolation boundaries",
        "containers", "privilege_escalation_research",
        ("docker_container", "container_runtime"),
        ("container_instance", "container_runtime"), "container.evidence_intake",
        (
            (
                "container.runtime_configuration",
                "Runtime configuration and security-context evidence.",
            ),
            ("container.mounts", "Container mount destinations and read/write properties."),
            ("container.network_bindings", "Published ports and network attachment evidence."),
        ),
        (
            "container.privilege_boundaries", "container.mount_exposure",
            "container.network_exposure", "container.runtime_controls",
        ),
        (
            "Review runtime boundaries; privileged flags or published ports alone "
            "do not prove host compromise."
        ),
    ),
    _manual_review_operation(
        "container.image_supply_chain_review",
        "Review container image provenance and component exposure",
        "containers", "vulnerability_research",
        ("docker_image", "oci_image"),
        ("container_image", "oci_image"), "container.evidence_intake",
        (
            (
                "container.image_metadata",
                "Image identity, digest, platform, and source provenance.",
            ),
            ("container.image_components", "SBOM or normalized image component inventory."),
        ),
        (
            "container.image_component_findings", "container.base_image_risks",
            "container.image_provenance_gaps",
        ),
        (
            "Review image components and provenance; tags and image configuration "
            "IDs are not immutable registry manifests."
        ),
    ),
    _manual_intake_operation(
        "database.evidence_intake", "Review supplied database inventory evidence",
        "database", "internal_reconnaissance",
        ("database_inventory", "database_schema"), ("database", "database_instance"),
        "Exact database instance or logical database reference.",
        "Operator-supplied database inventory, schema, or configuration export.",
        ("database.instances", "database.configurations", "database.schema_metadata"),
        "Organize supplied database evidence; no database connection is initiated.",
    ),
    _manual_review_operation(
        "database.access_control_review", "Review database authentication and access controls",
        "database", "vulnerability_research",
        ("database_inventory", "database_schema"), ("database", "database_instance"),
        "database.evidence_intake",
        (
            ("database.instances", "Database engine/version and instance identity evidence."),
            ("database.configurations", "Authentication, transport, and server configuration."),
        ),
        ("database.grants", "database.authentication_controls", "database.transport_controls"),
        "Review database access controls; schema metadata alone does not prove effective access.",
    ),
    _manual_intake_operation(
        "iot.evidence_intake", "Review supplied IoT and firmware evidence",
        "iot_firmware", "external_reconnaissance",
        ("firmware_inventory", "iot_inventory"),
        ("iot", "iot_device", "firmware", "firmware_image"),
        "Exact IoT device or firmware asset reference.",
        "Operator-supplied firmware analysis or device inventory reference.",
        ("iot.firmware_components", "iot.interfaces", "iot.update_metadata"),
        "Organize supplied firmware evidence; no device connection or extraction is performed.",
    ),
    _manual_review_operation(
        "iot.firmware_security_review", "Review IoT firmware security boundaries",
        "iot_firmware", "vulnerability_research",
        ("firmware_inventory", "iot_inventory"),
        ("iot", "iot_device", "firmware", "firmware_image"), "iot.evidence_intake",
        (
            ("iot.firmware_components", "Normalized firmware component inventory."),
            ("iot.interfaces", "Observed interfaces and exposed protocol metadata."),
        ),
        ("iot.security_controls", "iot.update_mechanism", "iot.validation_gaps"),
        "Review firmware controls; candidate weaknesses remain unconfirmed.",
    ),
    _manual_intake_operation(
        "network_appliance.evidence_intake",
        "Review supplied network-appliance configuration evidence",
        "network_appliance", "internal_reconnaissance",
        ("appliance_configuration", "network_appliance_inventory"),
        ("network_appliance",), "Exact network-appliance asset reference.",
        "Operator-supplied configuration backup or management inventory.",
        ("appliance.configuration", "appliance.interfaces", "appliance.management_plane"),
        "Review supplied appliance configuration; no login or configuration change is performed.",
    ),
    _manual_review_operation(
        "network_appliance.management_review",
        "Review network-appliance management-plane exposure",
        "network_appliance", "vulnerability_research",
        ("appliance_configuration", "network_appliance_inventory"),
        ("network_appliance",), "network_appliance.evidence_intake",
        (
            ("appliance.configuration", "Configuration snapshot with device/version provenance."),
            ("appliance.management_plane",
             "Management interfaces and access-control configuration."),
        ),
        ("appliance.management_exposure", "appliance.access_controls", "appliance.validation_gaps"),
        "Review management-plane controls; configured interfaces do not prove reachability.",
    ),
    CoreOperation(
        operation_id="kubernetes.rbac_path_review",
        title="Kubernetes RBAC and audit-path review",
        domain="kubernetes",
        phase="internal_reconnaissance",
        entry_points=("kubernetes_cluster", "kubernetes_inventory", "audit_events"),
        prerequisites=(
            OperationPrerequisite(
                "input", "cluster_id", "An operator-supplied stable cluster identifier.",
                asset_types=("k8s_cluster",),
            ),
            OperationPrerequisite(
                "evidence",
                "kubernetes.inventory",
                "A normalized inventory for the selected cluster.",
                ("kubernetes.inventory_import",),
            ),
            OperationPrerequisite(
                "evidence",
                "kubernetes.rbac_bindings",
                "Role/ClusterRole and binding inventory.",
                ("kubernetes.inventory_import",),
            ),
            OperationPrerequisite(
                "evidence",
                "kubernetes.audit_events",
                "Audit events for the assessment window.",
                ("kubernetes.audit_import",),
            ),
        ),
        assessment_profiles=("gray_box", "white_box", "hybrid"),
        expected_evidence=(
            "kubernetes.rbac_paths",
            "kubernetes.actor_target_links",
            "kubernetes.audit_correlations",
        ),
        summary="Correlate RBAC privilege paths with observed workload and audit activity.",
    ),
    CoreOperation(
        operation_id="kubernetes.inventory_import",
        title="Import Kubernetes inventory",
        domain="kubernetes",
        phase="internal_reconnaissance",
        entry_points=("kubernetes_cluster", "kubernetes_inventory"),
        prerequisites=(
            OperationPrerequisite(
                "input", "cluster_id", "An operator-supplied stable cluster identifier.",
                asset_types=("k8s_cluster",),
            ),
            OperationPrerequisite(
                "input", "inventory_source", "A supplied manifest, export, or inventory artifact."
            ),
        ),
        expected_evidence=("kubernetes.inventory", "kubernetes.rbac_bindings"),
        summary="Normalize supplied Kubernetes objects without connecting to a cluster.",
    ),
    CoreOperation(
        operation_id="kubernetes.audit_import",
        title="Import Kubernetes audit events",
        domain="kubernetes",
        phase="internal_reconnaissance",
        entry_points=("kubernetes_cluster", "audit_events"),
        prerequisites=(
            OperationPrerequisite(
                "input", "cluster_id", "The cluster identifier matching the inventory.",
                asset_types=("k8s_cluster",),
            ),
            OperationPrerequisite(
                "input", "audit_source", "A supplied audit-event export and capture window."
            ),
        ),
        expected_evidence=("kubernetes.audit_events",),
        summary="Normalize supplied audit events while preserving their capture-time provenance.",
    ),
    CoreOperation(
        operation_id="kubernetes.workload_change_review",
        title="Kubernetes workload-change review",
        domain="kubernetes",
        phase="internal_reconnaissance",
        entry_points=("kubernetes_cluster", "kubernetes_inventory", "audit_events"),
        prerequisites=(
            OperationPrerequisite(
                "input", "cluster_id", "An operator-supplied stable cluster identifier.",
                asset_types=("k8s_cluster",),
            ),
            OperationPrerequisite(
                "evidence",
                "kubernetes.inventory",
                "A normalized inventory for the selected cluster.",
                ("kubernetes.inventory_import",),
            ),
            OperationPrerequisite(
                "evidence",
                "kubernetes.workload_snapshots",
                "At least two comparable workload snapshots.",
                ("kubernetes.workload_snapshot_import",),
            ),
            OperationPrerequisite(
                "evidence",
                "kubernetes.audit_events",
                "Audit events covering the compared snapshots.",
                ("kubernetes.audit_import",),
            ),
        ),
        assessment_profiles=("gray_box", "white_box", "hybrid"),
        expected_evidence=(
            "kubernetes.workload_changes",
            "kubernetes.audit_correlations",
        ),
        summary="Correlate observed workload changes with audit-event provenance.",
    ),
    CoreOperation(
        operation_id="kubernetes.workload_snapshot_import",
        title="Import Kubernetes workload snapshots",
        domain="kubernetes",
        phase="internal_reconnaissance",
        entry_points=("kubernetes_cluster", "kubernetes_inventory"),
        prerequisites=(
            OperationPrerequisite(
                "input", "cluster_id", "The cluster identifier matching other evidence.",
                asset_types=("k8s_cluster",),
            ),
            OperationPrerequisite(
                "input", "snapshot_sources", "Two or more timestamped workload snapshots."
            ),
        ),
        expected_evidence=("kubernetes.workload_snapshots",),
        summary="Normalize operator-supplied snapshots; no cluster polling is initiated.",
    ),

    # Post-reconnaissance workflow operations. These are evidence-driven
    # analysis/research steps; they do not execute exploits or alter targets.
    CoreOperation(
        operation_id="vulnerability.finding_review",
        title="Vulnerability validation and research",
        domain="vulnerability",
        phase="vulnerability_research",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "finding_ref", "A finding or candidate-vulnerability reference.",
            ),
            OperationPrerequisite(
                "evidence", "vulnerability.candidates",
                "Provenance-bound candidate vulnerability evidence.",
            ),
        ),
        expected_evidence=("vulnerability.reviewed_findings",),
        summary="Correlate affected components, exposure, prerequisites, and validation gaps.",
    ),
    CoreOperation(
        operation_id="poc.engineering_review",
        title="PoC engineering and validation review",
        domain="poc",
        phase="poc_engineering",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "finding_ref", "The finding this PoC is intended to validate.",
            ),
            OperationPrerequisite(
                "evidence", "vulnerability.reviewed_findings",
                "A reviewed finding with provenance and validation context.",
                ("vulnerability.finding_review",),
            ),
        ),
        expected_evidence=("poc.source_revisions", "poc.static_validation"),
        summary=(
            "Plan diagnostic or exploit-PoC authoring and static validation. "
            "This operation never executes PoC code."
        ),
    ),
    CoreOperation(
        operation_id="access.initial_access_readiness",
        title="Initial-access readiness review",
        domain="access",
        phase="initial_access",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "finding_ref", "The reviewed finding and intended access path.",
            ),
            OperationPrerequisite(
                "evidence", "poc.static_validation",
                "A reviewed PoC revision with static-validation evidence.",
                ("poc.engineering_review",),
            ),
        ),
        expected_evidence=("access.readiness_assessments",),
        summary=(
            "Assess operational prerequisites and evidence relevant to an initial-access "
            "decision; the operator chooses whether and how to proceed."
        ),
    ),
    CoreOperation(
        operation_id="internal.environment_review",
        title="Internal environment reconnaissance",
        domain="internal",
        phase="internal_reconnaissance",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "session_ref", "A verified session/access-context reference.",
            ),
            OperationPrerequisite(
                "evidence", "access.session_observations",
                "Evidence that initial access was obtained and reviewed.",
            ),
        ),
        expected_evidence=("internal.host_inventory", "internal.network_inventory"),
        summary=(
            "Correlate host, identity, network, and reachable-resource observations "
            "from an existing authorized access context."
        ),
    ),
    CoreOperation(
        operation_id="privilege_escalation.path_review",
        title="Privilege-escalation path research",
        domain="privilege",
        phase="privilege_escalation_research",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "session_ref", "The verified session being assessed.",
            ),
            OperationPrerequisite(
                "evidence", "access.session_observations",
                "A verified access context.",
            ),
            OperationPrerequisite(
                "evidence", "internal.host_inventory",
                "Host and local security-configuration evidence.",
                ("internal.environment_review",),
            ),
        ),
        expected_evidence=("privilege.escalation_candidates",),
        summary=(
            "Identify and rank privilege-escalation hypotheses from collected "
            "configuration and identity evidence; do not execute escalation."
        ),
    ),
    CoreOperation(
        operation_id="persistence.research_review",
        title="Persistence opportunity research",
        domain="persistence",
        phase="persistence_research",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "host_ref", "The host or system represented by collected evidence.",
                asset_types=("host", "ip_address", "hostname", "device"),
            ),
            OperationPrerequisite(
                "evidence", "access.session_observations",
                "A verified access context.",
            ),
            OperationPrerequisite(
                "evidence", "internal.host_inventory",
                "Host configuration and security-control inventory.",
                ("internal.environment_review",),
            ),
        ),
        expected_evidence=("persistence.candidates",),
        summary=(
            "Review persistence exposure and defensive detections from evidence. "
            "No persistence mechanism is installed or modified."
        ),
    ),
    CoreOperation(
        operation_id="post_exploitation.evidence_review",
        title="Post-exploitation evidence review",
        domain="post_exploitation",
        phase="post_exploitation_research",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "session_ref", "The verified access context under review.",
            ),
            OperationPrerequisite(
                "evidence", "access.session_observations",
                "A verified access context.",
            ),
            OperationPrerequisite(
                "evidence", "internal.host_inventory",
                "The internal environment inventory.",
                ("internal.environment_review",),
            ),
        ),
        expected_evidence=("post_exploitation.observations",),
        summary=(
            "Correlate collected post-access evidence and impact hypotheses without "
            "performing destructive or data-exfiltration actions."
        ),
    ),
    CoreOperation(
        operation_id="lateral_movement.path_review",
        title="Lateral-movement and pivot-path research",
        domain="lateral",
        phase="lateral_movement_research",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "network_ref", "The assessed internal network or trust boundary.",
                asset_types=("network",),
            ),
            OperationPrerequisite(
                "evidence", "internal.network_inventory",
                "A provenance-bound internal network inventory.",
                ("internal.environment_review",),
            ),
            OperationPrerequisite(
                "evidence", "privilege.escalation_candidates",
                "Reviewed identity and privilege-path hypotheses.",
                ("privilege_escalation.path_review",),
            ),
        ),
        expected_evidence=("lateral.movement_candidates",),
        summary=(
            "Map candidate trust and reachability paths for operator review; "
            "do not pivot or authenticate to adjacent systems."
        ),
    ),
    CoreOperation(
        operation_id="cleanup.recovery_review",
        title="Cleanup and recovery review",
        domain="cleanup",
        phase="cleanup_recovery",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "engagement_id", "The engagement whose activity is being closed.",
            ),
            OperationPrerequisite(
                "evidence", "execution.activity_ledger",
                "An auditable ledger of executed activities and created artifacts.",
            ),
        ),
        expected_evidence=("cleanup.recovery_checklist",),
        summary="Reconcile activity records and prepare operator-reviewed cleanup and recovery.",
    ),
    CoreOperation(
        operation_id="network.dns_resolution",
        title="DNS record resolution",
        domain="network",
        phase="external_reconnaissance",
        entry_points=("domain", "hostname"),
        prerequisites=(
            OperationPrerequisite(
                "input", "domain", "One explicit DNS domain to resolve.",
                asset_types=("domain", "hostname"),
            ),
        ),
        expected_evidence=("network.dns_records", "network.resolved_addresses"),
        action_category=ScopeAction.LOW_IMPACT_DISCOVERY,
        summary=(
            "Resolve DNS records with dnsx using a single normalized domain; "
            "answers remain unverified observations until independently assessed."
        ),
    ),
    CoreOperation(
        operation_id="web.vulnerability_scan",
        title="Bounded web vulnerability scan",
        domain="web_api",
        phase="vulnerability_research",
        entry_points=("web_url",),
        prerequisites=(
            OperationPrerequisite(
                "input", "base_url",
                "One explicit HTTP(S) application URL for a bounded Nuclei scan.",
                asset_types=("url",),
            ),
        ),
        expected_evidence=("web.vulnerability_findings", "vulnerability.candidates"),
        action_category=ScopeAction.ACTIVE_SCANNING,
        summary=(
            "Run a rate-limited, single-target Nuclei scan while recording a fresh "
            "advisory Scope decision; template matches remain unverified observations."
        ),
    ),
    CoreOperation(
        operation_id="report.evidence_synthesis",
        title="Reporting and evidence synthesis",
        domain="reporting",
        phase="reporting",
        entry_points=("*",),
        prerequisites=(
            OperationPrerequisite(
                "input", "engagement_id", "The engagement to report on.",
            ),
            OperationPrerequisite(
                "evidence", "engagement.evidence_index",
                "The engagement's provenance-bound evidence index.",
            ),
        ),
        expected_evidence=("report.draft", "report.evidence_traceability"),
        summary=(
            "Synthesize confirmed findings, unresolved hypotheses, limitations, "
            "and remediation evidence into a traceable report."
        ),
    ),
)

_OPERATOR_EVIDENCE_ONLY_OPERATION_IDS = frozenset({
    "mobile.evidence_intake",
    "mobile.application_surface_review",
    "wireless.evidence_intake",
    "wireless.security_review",
    "endpoint.evidence_intake",
    "endpoint.privilege_boundary_review",
    "cloud.evidence_intake",
    "cloud.identity_policy_review",
    "container.evidence_intake",
    "container.runtime_security_review",
    "container.image_supply_chain_review",
    "database.evidence_intake",
    "database.access_control_review",
    "iot.evidence_intake",
    "iot.firmware_security_review",
    "network_appliance.evidence_intake",
    "network_appliance.management_review",
})

_OPERATION_INDEX = {item.operation_id: item for item in _OPERATIONS}
_STAGE_PHASE_ALIASES = {
    "lateral_movement_pivot_research": "lateral_movement_research",
}


def stage_phase(stage_id: str) -> str:
    """Resolve the Core phase represented by a lifecycle Stage Hub identifier."""
    return _STAGE_PHASE_ALIASES.get(stage_id, stage_id)


def list_core_operations(*, domain: str | None = None) -> list[dict[str, object]]:
    """Return stable operation metadata, optionally filtered by domain."""
    items = _OPERATIONS
    if domain is not None:
        items = tuple(item for item in items if item.domain == domain)
    return [
        {
            **asdict(item),
            "action_category": item.action_category.value,
            "operator_evidence_only": item.operation_id in _OPERATOR_EVIDENCE_ONLY_OPERATION_IDS,
            "prerequisites": [asdict(req) for req in item.prerequisites],
        }
        for item in items
    ]


def list_stage_operations(stage_id: str) -> list[dict[str, object]]:
    """Return all registered Core operations for one lifecycle stage."""
    phase = stage_phase(stage_id)
    return [item for item in list_core_operations() if item["phase"] == phase]


def build_operation_plan(
    *,
    engagement: Mapping[str, Any],
    operation_id: str,
    entry_point: str,
    inputs: Mapping[str, Any] | None = None,
    evidence: Sequence[str] = (),
    verified_evidence: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, object]:
    """Evaluate one explicitly selected operation without imposing phase order.

    ``evidence`` contains caller claims only. A prerequisite is satisfied only
    by evidence supplied through the trusted resolver input.
    """
    operation = _OPERATION_INDEX.get(operation_id)
    if operation is None:
        raise ValueError(f"Unknown Core operation: {operation_id}")

    supplied_inputs = inputs or {}
    supplied_evidence = set(evidence)
    verified_records = dict(verified_evidence or {})

    def evidence_matches_context(key: str, record: Mapping[str, Any]) -> bool:
        binding = evidence_context_binding(key)
        if binding is None:
            return True
        input_key, source_key = binding
        expected_context = supplied_inputs.get(input_key)
        # Domain-scoped evidence must never be promoted without an explicit
        # operation context to bind it to. Missing context is not a wildcard.
        if expected_context in (None, "", []):
            return False
        sources = record.get("sources")
        if not isinstance(sources, list):
            return False
        expected_value = str(expected_context)
        return any(
            isinstance(source, Mapping)
            and source.get(source_key) is not None
            and str(source[source_key]) == expected_value
            for source in sources
        )

    verified_keys = {
        key for key, record in verified_records.items()
        if isinstance(record, Mapping) and evidence_matches_context(key, record)
    }
    unverified_claims = sorted(supplied_evidence - verified_keys)
    missing: list[dict[str, str]] = []
    branch_candidates: dict[str, dict[str, object]] = {}
    for requirement in operation.prerequisites:
        if requirement.kind == "input":
            value = supplied_inputs.get(requirement.key)
            present = value is not None and value != "" and value != []
        else:
            present = requirement.key in verified_keys
        if present:
            continue
        missing.append({
            "kind": requirement.kind,
            "key": requirement.key,
            "description": requirement.description,
        })
        for provider_id in requirement.providers:
            provider = _OPERATION_INDEX[provider_id]
            provider_missing_inputs = [
                item.key for item in provider.prerequisites
                if item.kind == "input"
                and (
                    supplied_inputs.get(item.key) is None
                    or supplied_inputs.get(item.key) == ""
                    or supplied_inputs.get(item.key) == []
                )
            ]
            provider_missing_evidence = [
                item.key for item in provider.prerequisites
                if item.kind == "evidence" and item.key not in verified_keys
            ]
            branch_candidates.setdefault(provider_id, {
                "operation_id": provider_id,
                "title": provider.title,
                "domain": provider.domain,
                "phase": provider.phase,
                "entry_points": list(provider.entry_points),
                "provider_missing_inputs": provider_missing_inputs,
                "provider_missing_evidence": provider_missing_evidence,
                "triggered_by": [],
            })["triggered_by"].append(requirement.key)

    entry_point_compatible = (
        "*" in operation.entry_points or entry_point in operation.entry_points
    )
    stealth_strategy = StealthStrategy.model_validate(
        engagement.get("stealth_strategy") or {}
    )
    stealth_context = build_stealth_phase_context(
        operation.phase, stealth_strategy
    )
    assessment_profile = str(engagement.get("assessment_profile") or "black_box")
    profile_compatible = assessment_profile in operation.assessment_profiles
    impact_profile = str(
        engagement.get("execution_impact_profile") or "passive"
    )
    try:
        impact_allowed = impact_profile_allows_action(
            impact_profile, operation.action_category
        )
    except ValueError:
        impact_allowed = False

    if not entry_point_compatible:
        status = "incompatible_entry_point"
    elif not profile_compatible:
        status = "profile_incompatible"
    elif missing:
        status = "needs_prerequisites"
    else:
        status = "ready_for_analysis"

    providers = list(branch_candidates.values())
    if len(providers) > 1:
        branch_type = "parallel"
    elif providers:
        branch_type = "backward"
    else:
        branch_type = "operator_input"
    branches = [
        {
            "branch_type": branch_type,
            "operation": item,
            "automatic_execution": False,
        }
        for item in sorted(providers, key=lambda value: str(value["operation_id"]))
    ]
    operator_requests = [
        item for item in missing if item["kind"] == "input"
    ]

    forward_candidates: list[dict[str, object]] = []
    if entry_point_compatible and not missing:
        available_after_selected = verified_keys | set(operation.expected_evidence)
        for candidate in _OPERATIONS:
            if candidate.operation_id == operation.operation_id:
                continue
            newly_satisfied = [
                item.key
                for item in candidate.prerequisites
                if item.kind == "evidence" and item.key in operation.expected_evidence
            ]
            if not newly_satisfied:
                continue
            missing_prerequisites = [
                {
                    "kind": item.kind,
                    "key": item.key,
                    "description": item.description,
                }
                for item in candidate.prerequisites
                if (
                    item.kind == "evidence" and item.key not in available_after_selected
                )
                or (
                    item.kind == "input"
                    and (
                        supplied_inputs.get(item.key) is None
                        or supplied_inputs.get(item.key) == ""
                        or supplied_inputs.get(item.key) == []
                    )
                )
            ]
            remaining = [item["key"] for item in missing_prerequisites]
            forward_candidates.append({
                "branch_type": "forward",
                "operation_id": candidate.operation_id,
                "title": candidate.title,
                "domain": candidate.domain,
                "phase": candidate.phase,
                "enabled_by": newly_satisfied,
                "remaining_prerequisites": remaining,
                "missing_prerequisites": missing_prerequisites,
                "status_after_selected_result": (
                    "ready_for_analysis" if not remaining else "needs_prerequisites"
                ),
                "selection_required": True,
                "automatic_task_creation": False,
                "automatic_execution": False,
            })
    return {
        "engagement_id": engagement.get("engagement_id"),
        "campaign_lifecycle_entry_point": engagement.get(
            "lifecycle_entry_point", "external_reconnaissance"
        ),
        "selected_operation": operation.operation_id,
        "selected_phase": operation.phase,
        "entry_point": entry_point,
        "status": status,
        "stealth_strategy": stealth_strategy.model_dump(mode="json"),
        "stealth_strategy_version": int(engagement.get("stealth_strategy_version") or 1),
        "stealth_context": stealth_context,
        "entry_point_compatible": entry_point_compatible,
        "assessment_profile_compatible": profile_compatible,
        "impact_profile_allows_action": impact_allowed,
        "missing_prerequisites": missing,
        "unverified_evidence_claims": [
            {
                "key": key,
                "status": "unverified",
                "reason": (
                    "A caller-supplied evidence label is not a canonical artifact "
                    "reference and cannot satisfy an operation prerequisite."
                ),
            }
            for key in unverified_claims
        ],
        "verified_evidence": [
            {"key": key, **dict(verified_records[key])}
            for key in sorted(verified_keys)
        ],
        "operator_input_requests": operator_requests,
        "suggested_branches": branches,
        "forward_candidates": sorted(
            forward_candidates, key=lambda item: str(item["operation_id"])
        ),
        "expected_evidence": list(operation.expected_evidence),
        "orchestration_context": {
            "operating_mode": engagement.get("operating_mode"),
            "operator_start_required": engagement.get("operating_mode") == "manual",
            "operator_approval_required": engagement.get("operating_mode") == "assisted",
            "automated_mode_uses_configured_task_lifecycle": True,
            "stealth_strategy_is_independent": True,
        },
        "execution_gate": {
            "action_category": operation.action_category.value,
            "scope_mode": engagement.get("scope_mode"),
            "scope_recheck_required": True,
            "approval_policy_recheck_required": True,
            "automatic_task_creation": False,
            "automatic_execution": False,
            "stealth_strategy_changes_permissions": False,
            "scope_decisions_are_advisory": True,
            "impact_profile_is_advisory": True,
        },
        "interpretation": (
            "The selected operation was evaluated directly; earlier lifecycle "
            "phases are not prerequisites unless explicitly listed above. "
            "Suggested branches are evidence/input dependencies, not completed "
            "work. Caller-supplied evidence labels remain unverified until a trusted "
            "resolver validates engagement ownership, integrity, and provenance. "
            "Scope and impact decisions are advisory metadata, not permission gates. "
            "Operating-mode and explicitly configured approval settings shape the "
            "Task lifecycle; the operator retains control of execution."
        ),
    }




_CWE_DOMAIN_OPERATION_IDS: dict[str, tuple[str, ...]] = {
    "web_api": ("web.endpoint_inventory", "vulnerability.finding_review"),
    "network": ("network.service_inventory", "vulnerability.finding_review"),
    "linux_windows": (
        "internal.environment_review",
        "privilege_escalation.path_review",
        "endpoint.evidence_intake",
        "endpoint.privilege_boundary_review",
    ),
    "identity_ad": ("internal.environment_review", "privilege_escalation.path_review"),
    "mobile": (
        "vulnerability.finding_review",
        "mobile.evidence_intake",
        "mobile.application_surface_review",
    ),
    "wireless": (
        "network.service_inventory",
        "wireless.evidence_intake",
        "wireless.security_review",
    ),
    "cloud": (
        "vulnerability.finding_review",
        "cloud.evidence_intake",
        "cloud.identity_policy_review",
    ),
    "containers": (
        "container.evidence_intake",
        "container.runtime_security_review",
        "container.image_supply_chain_review",
        "kubernetes.inventory_import",
        "kubernetes.rbac_path_review",
    ),
    "database": (
        "vulnerability.finding_review",
        "database.evidence_intake",
        "database.access_control_review",
    ),
    "source_code": ("source.code_review", "source.dependency_review"),
    "iot_firmware": (
        "network.service_inventory",
        "vulnerability.finding_review",
        "iot.evidence_intake",
        "iot.firmware_security_review",
    ),
    "network_appliance": (
        "network.service_inventory", "vulnerability.finding_review",
        "network_appliance.evidence_intake",
        "network_appliance.management_review",
    ),
    "general": ("vulnerability.finding_review",),
}


def build_cwe_follow_up_operation_candidates(
    *,
    engagement: Mapping[str, Any],
    cwe_action: Mapping[str, Any],
) -> list[dict[str, object]]:
    """Project CWE evidence gaps onto compatible Core operations without handoff.

    Candidate plans intentionally have no caller-supplied inputs or evidence.
    They expose the real operation prerequisites and policy compatibility while
    leaving target selection, evidence resolution, persistence, and task handoff
    to their normal, separately reviewed workflows.
    """
    raw_domains = cwe_action.get("domains", [])
    domains = sorted({
        str(value) for value in raw_domains
        if isinstance(value, str) and value in _CWE_DOMAIN_OPERATION_IDS
    })
    if not domains:
        domains = ["general"]

    def bounded_strings(key: str) -> list[str]:
        values = cwe_action.get(key, [])
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            return []
        return list(dict.fromkeys(
            value.strip() for value in values
            if isinstance(value, str) and value.strip()
        ))[:100]

    raw_asset_resolution = cwe_action.get("asset_resolution")
    asset_resolution = (
        dict(raw_asset_resolution)
        if isinstance(raw_asset_resolution, Mapping)
        else {"status": "unresolved", "target_binding": False}
    )
    source_context = {
        "action_id": cwe_action.get("action_id"),
        "cwe_id": cwe_action.get("cwe_id"),
        "asset_key": cwe_action.get("asset_key"),
        "finding_ids": bounded_strings("finding_ids"),
        "source_families": bounded_strings("source_families"),
        "independent_source_count": cwe_action.get("independent_source_count", 0),
        "corroboration_state": cwe_action.get("corroboration_state"),
        "asset_resolution": asset_resolution,
        "missing_evidence": bounded_strings("missing_evidence"),
        "contradictory_evidence_refs": bounded_strings(
            "contradictory_evidence_refs"
        ),
        "related_hypotheses": (
            list(cwe_action.get("related_hypotheses", []))[:100]
            if isinstance(cwe_action.get("related_hypotheses"), list)
            else []
        ),
        "confirmation_status": "not_confirmed",
        "target_binding": False,
        "scope_recheck_required": True,
    }

    operation_ids = list(dict.fromkeys(
        operation_id
        for domain in domains
        for operation_id in _CWE_DOMAIN_OPERATION_IDS[domain]
    ))
    candidates: list[dict[str, object]] = []
    for operation_id in operation_ids:
        operation = _OPERATION_INDEX[operation_id]
        entry_point = next(
            (value for value in operation.entry_points if value != "*"),
            "cwe_follow_up",
        )
        plan = build_operation_plan(
            engagement=engagement,
            operation_id=operation_id,
            entry_point=entry_point,
            inputs={},
            evidence=(),
            verified_evidence={},
        )
        candidates.append({
            "operation_id": operation_id,
            "title": operation.title,
            "domain": operation.domain,
            "phase": operation.phase,
            "entry_point": entry_point,
            "status": plan["status"],
            "assessment_profile_compatible": plan["assessment_profile_compatible"],
            "impact_profile_allows_action": plan["impact_profile_allows_action"],
            "action_category": operation.action_category.value,
            "missing_prerequisites": plan["missing_prerequisites"],
            "operator_input_requests": plan["operator_input_requests"],
            "suggested_branches": plan["suggested_branches"],
            "expected_evidence": plan["expected_evidence"],
            "source_context": source_context,
            "target_binding_required": True,
            "selection_required": True,
            "automatic_task_creation": False,
            "automatic_execution": False,
        })
    return candidates


def build_campaign_operation_candidates(
    *,
    engagement: Mapping[str, Any],
    inputs_by_operation: Mapping[
        str, Mapping[str, Any] | Sequence[Mapping[str, Any]]
    ] | None = None,
    evidence: Sequence[str] = (),
    verified_evidence: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, object]:
    """Evaluate every registered operation against one current evidence snapshot.

    This is a read-only campaign refresh: it does not persist plans, create Tasks,
    or execute tools. Inputs are supplied per operation so unrelated targets or
    sessions are never implicitly reused across branches.
    """
    operation_inputs = inputs_by_operation or {}
    candidates: list[dict[str, object]] = []
    for operation in _OPERATIONS:
        raw_contexts = operation_inputs.get(operation.operation_id, {})
        if isinstance(raw_contexts, Mapping):
            contexts: tuple[Mapping[str, Any], ...] = (raw_contexts,)
        elif isinstance(raw_contexts, Sequence) and not isinstance(
            raw_contexts, (str, bytes, bytearray)
        ):
            contexts = tuple(
                item for item in raw_contexts if isinstance(item, Mapping)
            ) or ({},)
        else:
            contexts = ({},)

        for supplied in contexts:
            entry_point = str(
                supplied.get("entry_point")
                or (
                    "campaign_context"
                    if "*" in operation.entry_points
                    else operation.entry_points[0]
                )
            )
            plan = build_operation_plan(
                engagement=engagement,
                operation_id=operation.operation_id,
                entry_point=entry_point,
                inputs=supplied,
                evidence=evidence,
                verified_evidence=verified_evidence,
            )
            serialized_context = json.dumps(
                dict(supplied),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                default=str,
            )
            context_key = hashlib.sha256(
                serialized_context.encode("utf-8")
            ).hexdigest()
            candidates.append({
                "operation_id": operation.operation_id,
                "title": operation.title,
                "domain": operation.domain,
                "phase": operation.phase,
                "entry_point": entry_point,
                "context_key": context_key,
                "status": plan["status"],
                "missing_prerequisites": plan["missing_prerequisites"],
                "operator_input_requests": plan["operator_input_requests"],
                "suggested_branches": plan["suggested_branches"],
                "forward_candidates": plan["forward_candidates"],
                "expected_evidence": plan["expected_evidence"],
                "automatic_execution": False,
                "plan": plan,
            })

    status_order = {
        "ready_for_analysis": 0,
        "needs_prerequisites": 1,
        "profile_incompatible": 2,
        "incompatible_entry_point": 4,
    }
    candidates.sort(key=lambda item: (
        status_order.get(str(item["status"]), 5),
        str(item["phase"]),
        str(item["operation_id"]),
    ))
    counts: dict[str, int] = {}
    for item in candidates:
        status = str(item["status"])
        counts[status] = counts.get(status, 0) + 1
    ready = sorted({
        str(item["operation_id"])
        for item in candidates
        if item["status"] == "ready_for_analysis"
    })
    return {
        "engagement_id": engagement.get("engagement_id"),
        "entry_point": "campaign_evidence_refresh",
        "summary": {
            "operation_count": len(candidates),
            "ready_count": len(ready),
            "status_counts": dict(sorted(counts.items())),
        },
        "ready_operations": ready,
        "candidates": candidates,
        "automatic_task_creation": False,
        "automatic_execution": False,
        "interpretation": (
            "All registered operations were re-evaluated against the same trusted "
            "evidence snapshot. Only resolver-verified, context-bound evidence can "
            "satisfy evidence prerequisites; caller labels remain untrusted. "
            "Operator inputs are isolated per operation. This refresh is advisory "
            "and does not create Tasks, authorize targets, or execute tools."
        ),
    }
