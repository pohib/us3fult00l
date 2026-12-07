"""Deterministic operation registry and arbitrary-entry Core planning.

The registry describes analysis capabilities and their evidence dependencies. It
never executes tools, assumes authorization, or marks evidence as confirmed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from vre.core.operating import (
    StealthStrategy,
    build_stealth_phase_context,
    impact_profile_allows_action,
)
from vre.core.scope import ScopeAction


@dataclass(frozen=True)
class OperationPrerequisite:
    """One explicit input/evidence requirement and optional producing operations."""

    kind: str
    key: str
    description: str
    providers: tuple[str, ...] = ()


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


_OPERATIONS: tuple[CoreOperation, ...] = (
    CoreOperation(
        operation_id="network.service_inventory",
        title="Network service inventory",
        domain="network",
        phase="external_reconnaissance",
        entry_points=("network_target", "ip", "cidr", "hostname"),
        prerequisites=(
            OperationPrerequisite(
                "input", "target", "One explicit IP, CIDR, or hostname."
            ),
        ),
        expected_evidence=("network.hosts", "network.services"),
        summary="Normalize existing network observations or prepare a bounded inventory request.",
    ),
    CoreOperation(
        operation_id="web.endpoint_inventory",
        title="Web/API endpoint inventory",
        domain="web_api",
        phase="external_reconnaissance",
        entry_points=("web_url", "openapi_schema", "graphql_schema"),
        prerequisites=(
            OperationPrerequisite(
                "input", "base_url", "An explicit application URL or API base URL."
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
                "input", "source_ref", "A repository, archive, or SBOM reference."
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
    CoreOperation(
        operation_id="kubernetes.rbac_path_review",
        title="Kubernetes RBAC and audit-path review",
        domain="kubernetes",
        phase="internal_reconnaissance",
        entry_points=("kubernetes_cluster", "kubernetes_inventory", "audit_events"),
        prerequisites=(
            OperationPrerequisite(
                "input", "cluster_id", "An operator-supplied stable cluster identifier."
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
                "input", "cluster_id", "An operator-supplied stable cluster identifier."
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
                "input", "cluster_id", "The cluster identifier matching the inventory."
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
                "input", "cluster_id", "An operator-supplied stable cluster identifier."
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
                "input", "cluster_id", "The cluster identifier matching other evidence."
            ),
            OperationPrerequisite(
                "input", "snapshot_sources", "Two or more timestamped workload snapshots."
            ),
        ),
        expected_evidence=("kubernetes.workload_snapshots",),
        summary="Normalize operator-supplied snapshots; no cluster polling is initiated.",
    ),
)


_OPERATION_INDEX = {item.operation_id: item for item in _OPERATIONS}
def list_core_operations(*, domain: str | None = None) -> list[dict[str, object]]:
    """Return stable operation metadata, optionally filtered by domain."""
    items = _OPERATIONS
    if domain is not None:
        items = tuple(item for item in items if item.domain == domain)
    return [
        {
            **asdict(item),
            "action_category": item.action_category.value,
            "prerequisites": [asdict(req) for req in item.prerequisites],
        }
        for item in items
    ]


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
        context_bindings = (
            ("kubernetes.", "cluster_id", "cluster_id"),
            ("network.", "target", "target"),
            ("web.", "base_url", "base_url"),
            ("source.", "source_ref", "source_ref"),
        )
        binding = next(
            (item for item in context_bindings if key.startswith(item[0])),
            None,
        )
        if binding is None:
            return True
        _prefix, input_key, source_key = binding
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
    elif not impact_allowed:
        status = "impact_profile_blocked"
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
    if status == "ready_for_analysis":
        available_after_selected = verified_keys | set(operation.expected_evidence)
        for candidate in _OPERATIONS:
            if candidate.operation_id == operation.operation_id:
                continue
            candidate_inputs_present = all(
                supplied_inputs.get(item.key) is not None
                and supplied_inputs.get(item.key) != ""
                and supplied_inputs.get(item.key) != []
                for item in candidate.prerequisites
                if item.kind == "input"
            )
            newly_satisfied = [
                item.key
                for item in candidate.prerequisites
                if item.kind == "evidence" and item.key in operation.expected_evidence
            ]
            if not candidate_inputs_present or not newly_satisfied:
                continue
            remaining = [
                item.key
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
            forward_candidates.append({
                "branch_type": "forward",
                "operation_id": candidate.operation_id,
                "title": candidate.title,
                "domain": candidate.domain,
                "phase": candidate.phase,
                "enabled_by": newly_satisfied,
                "remaining_prerequisites": remaining,
                "status_after_selected_result": (
                    "ready_for_analysis" if not remaining else "needs_prerequisites"
                ),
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
            "automated_mode_still_requires_policy_gates": True,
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
        },
        "interpretation": (
            "The selected operation was evaluated directly; earlier lifecycle "
            "phases are not prerequisites unless explicitly listed above. "
            "Suggested branches are evidence/input dependencies, not completed "
            "work. Caller-supplied evidence labels remain unverified until a trusted "
            "resolver validates engagement ownership, integrity, and provenance. "
            "Scope, impact, operating-mode, approval, and audit checks "
            "remain mandatory in the normal task lifecycle."
        ),
    }
