from __future__ import annotations

import pytest

from vre.core.operations import (
    build_campaign_operation_candidates,
    build_cwe_follow_up_operation_candidates,
    build_operation_plan,
    list_core_operations,
    list_stage_operations,
    stage_phase,
)


def test_operation_registry_is_stable_and_exposes_prerequisites() -> None:
    operations = list_core_operations()
    identifiers = [item["operation_id"] for item in operations]
    assert len(identifiers) == len(set(identifiers))
    assert "kubernetes.rbac_path_review" in identifiers
    selected = next(
        item for item in operations
        if item["operation_id"] == "kubernetes.rbac_path_review"
    )
    assert {item["key"] for item in selected["prerequisites"]} >= {
        "cluster_id",
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
    }


def test_docker_container_and_image_workflows_are_manual_and_prerequisite_driven() -> None:
    operations = {
        item["operation_id"]: item for item in list_core_operations()
    }
    assert {
        "container.evidence_intake",
        "container.runtime_security_review",
        "container.image_supply_chain_review",
    }.issubset(operations)
    runtime_review = operations["container.runtime_security_review"]
    image_review = operations["container.image_supply_chain_review"]
    assert runtime_review["assessment_profiles"] == ("gray_box", "white_box", "hybrid")
    assert image_review["assessment_profiles"] == ("gray_box", "white_box", "hybrid")

    runtime_plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-container",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id="container.runtime_security_review",
        entry_point="docker_container",
        inputs={"asset_ref": "container://sha256:" + "a" * 64},
    )
    assert runtime_plan["status"] == "needs_prerequisites"
    assert {
        item["key"] for item in runtime_plan["missing_prerequisites"]
    } == {
        "container.runtime_configuration",
        "container.mounts",
        "container.network_bindings",
    }
    assert {
        item["operation"]["operation_id"]
        for item in runtime_plan["suggested_branches"]
    } == {"container.evidence_intake"}
    assert runtime_plan["execution_gate"]["automatic_task_creation"] is False
    assert runtime_plan["execution_gate"]["automatic_execution"] is False

    image_plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-container",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id="container.image_supply_chain_review",
        entry_point="oci_image",
        inputs={"asset_ref": "oci://registry.example/image@sha256:" + "b" * 64},
    )
    assert image_plan["status"] == "needs_prerequisites"
    assert {
        item["key"] for item in image_plan["missing_prerequisites"]
    } == {"container.image_metadata", "container.image_components"}
    assert image_plan["execution_gate"]["automatic_execution"] is False


def test_container_cwe_follow_up_routes_to_docker_and_kubernetes_reviews() -> None:
    candidates = build_cwe_follow_up_operation_candidates(
        engagement={
            "engagement_id": "engagement-container",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        cwe_action={
            "action_id": "cwe-container-review",
            "cwe_id": "CWE-250",
            "domains": ["containers"],
        },
    )
    operation_ids = {item["operation_id"] for item in candidates}
    assert {
        "container.evidence_intake",
        "container.runtime_security_review",
        "container.image_supply_chain_review",
        "kubernetes.inventory_import",
        "kubernetes.rbac_path_review",
    }.issubset(operation_ids)
    assert all(item["selection_required"] is True for item in candidates)
    assert all(item["automatic_task_creation"] is False for item in candidates)
    assert all(item["automatic_execution"] is False for item in candidates)


def test_stage_operation_catalog_covers_every_registered_phase_operation() -> None:
    assert stage_phase("lateral_movement_pivot_research") == "lateral_movement_research"
    assert stage_phase("internal_reconnaissance") == "internal_reconnaissance"
    all_operations = list_core_operations()
    for stage_id in {str(item["phase"]) for item in all_operations}:
        expected = {
            item["operation_id"] for item in all_operations
            if item["phase"] == stage_phase(stage_id)
        }
        actual = {
            item["operation_id"] for item in list_stage_operations(stage_id)
        }
        assert actual == expected


def test_arbitrary_entry_point_does_not_require_earlier_lifecycle_phases() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-1",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id="kubernetes.rbac_path_review",
        entry_point="kubernetes_inventory",
        inputs={"cluster_id": "cluster-a"},
        verified_evidence={
            "kubernetes.inventory": {
                "source_type": "test_fixture",
                "integrity_verified": True,
                "sources": [{"cluster_id": "cluster-a"}],
            },
            "kubernetes.rbac_bindings": {
                "source_type": "test_fixture",
                "integrity_verified": True,
                "sources": [{"cluster_id": "cluster-a"}],
            },
            "kubernetes.audit_events": {
                "source_type": "test_fixture",
                "integrity_verified": True,
                "sources": [{"cluster_id": "cluster-a"}],
            },
        },
    )
    assert plan["status"] == "ready_for_analysis"
    assert plan["missing_prerequisites"] == []
    assert plan["selected_phase"] == "internal_reconnaissance"
    assert plan["execution_gate"]["scope_recheck_required"] is True
    assert plan["execution_gate"]["automatic_execution"] is False


def test_missing_kubernetes_sources_create_parallel_backward_branches() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-2",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "assisted",
        },
        operation_id="kubernetes.rbac_path_review",
        entry_point="kubernetes_cluster",
        inputs={"cluster_id": "cluster-b"},
        evidence=[],
    )
    assert plan["status"] == "needs_prerequisites"
    assert {item["key"] for item in plan["missing_prerequisites"]} == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
    }
    branches = plan["suggested_branches"]
    assert {item["operation"]["operation_id"] for item in branches} == {
        "kubernetes.inventory_import",
        "kubernetes.audit_import",
    }
    assert all(item["branch_type"] == "parallel" for item in branches)
    assert all(item["automatic_execution"] is False for item in branches)


def test_operation_plan_checks_entry_point_without_impact_profile_gate() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-3",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
        },
        operation_id="web.endpoint_inventory",
        entry_point="source_repository",
        inputs={"base_url": "https://example.invalid"},
    )
    assert plan["status"] == "incompatible_entry_point"
    assert plan["entry_point_compatible"] is False

    blocked = build_operation_plan(
        engagement={
            "engagement_id": "engagement-4",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
        },
        operation_id="web.endpoint_inventory",
        entry_point="web_url",
        inputs={"base_url": "https://example.invalid"},
    )
    assert blocked["status"] == "ready_for_analysis"
    assert blocked["impact_profile_allows_action"] is True


def test_bounded_nuclei_operation_requires_web_url_and_active_scanning() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-nuclei",
            "assessment_profile": "black_box",
            "execution_impact_profile": "active",
            "operating_mode": "manual",
        },
        operation_id="web.vulnerability_scan",
        entry_point="web_url",
        inputs={"base_url": "https://app.example.test"},
    )
    assert plan["status"] == "ready_for_analysis"
    assert plan["execution_gate"]["action_category"] == "active_scanning"
    assert plan["execution_gate"]["scope_recheck_required"] is True
    assert plan["execution_gate"]["automatic_execution"] is False
    assert plan["expected_evidence"] == [
        "web.vulnerability_findings",
        "vulnerability.candidates",
    ]

    incompatible = build_operation_plan(
        engagement={"assessment_profile": "black_box", "execution_impact_profile": "active"},
        operation_id="web.vulnerability_scan",
        entry_point="source_repository",
        inputs={"base_url": "https://app.example.test"},
    )
    assert incompatible["status"] == "incompatible_entry_point"





def test_impact_profile_is_advisory_and_does_not_hide_followups() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-impact-advisory",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
        },
        operation_id="network.service_inventory",
        entry_point="network_target",
        inputs={"target": "192.0.2.10"},
    )
    assert plan["status"] == "ready_for_analysis"
    assert plan["impact_profile_allows_action"] is True
    assert not plan["missing_prerequisites"]
    campaign = build_campaign_operation_candidates(
        engagement={
            "engagement_id": "engagement-impact-advisory",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
        },
        inputs_by_operation={
            "network.service_inventory": {
                "entry_point": "network_target",
                "target": "192.0.2.10",
            }
        },
    )
    assert "network.service_inventory" in campaign["ready_operations"]


def test_campaign_ready_operations_excludes_profile_incompatible_candidates() -> None:
    campaign = build_campaign_operation_candidates(
        engagement={
            "engagement_id": "engagement-profile-eligibility",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
        },
        inputs_by_operation={
            "kubernetes.rbac_path_review": {
                "entry_point": "kubernetes_inventory",
                "cluster_id": "cluster-1",
            }
        },
    )

    candidate = next(
        item for item in campaign["candidates"]
        if item["operation_id"] == "kubernetes.rbac_path_review"
    )
    assert candidate["status"] == "profile_incompatible"
    assert "kubernetes.rbac_path_review" not in campaign["ready_operations"]
    assert campaign["summary"]["ready_count"] == len(campaign["ready_operations"])


def test_campaign_planner_preserves_multiple_target_contexts_per_operation() -> None:
    campaign = build_campaign_operation_candidates(
        engagement={
            "engagement_id": "engagement-multi-target",
            "assessment_profile": "hybrid",
            "execution_impact_profile": "passive",
        },
        inputs_by_operation={
            "network.service_inventory": [
                {"entry_point": "ip", "target": "192.0.2.10"},
                {"entry_point": "ip", "target": "192.0.2.11"},
            ]
        },
    )

    candidates = [
        item for item in campaign["candidates"]
        if item["operation_id"] == "network.service_inventory"
    ]
    assert len(candidates) == 2
    assert len({item["context_key"] for item in candidates}) == 2
    assert all(item["status"] == "ready_for_analysis" for item in candidates)
    assert campaign["ready_operations"].count("network.service_inventory") == 1


def test_operation_plan_rejects_unknown_operation() -> None:
    with pytest.raises(ValueError, match="Unknown Core operation"):
        build_operation_plan(
            engagement={},
            operation_id="not.registered",
            entry_point="unknown",
        )



def test_ready_inventory_import_exposes_forward_workflow_candidates() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-5",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id="kubernetes.inventory_import",
        entry_point="kubernetes_cluster",
        inputs={
            "cluster_id": "cluster-c",
            "inventory_source": "inventory.json",
        },
    )
    assert plan["status"] == "ready_for_analysis"
    candidates = {
        item["operation_id"]: item for item in plan["forward_candidates"]
    }
    assert {
        "kubernetes.rbac_path_review",
        "kubernetes.workload_change_review",
    } <= set(candidates)
    assert all(
        item["branch_type"] == "forward"
        and item["automatic_execution"] is False
        for item in candidates.values()
    )



def test_kubernetes_rbac_review_respects_assessment_profile_and_mode_context() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-6",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
            "scope_mode": "scoped",
        },
        operation_id="kubernetes.rbac_path_review",
        entry_point="kubernetes_cluster",
        inputs={"cluster_id": "cluster-d"},
        verified_evidence={
            "kubernetes.inventory": {"source_type": "test_fixture", "integrity_verified": True},
            "kubernetes.rbac_bindings": {"source_type": "test_fixture", "integrity_verified": True},
            "kubernetes.audit_events": {"source_type": "test_fixture", "integrity_verified": True},
        },
    )
    assert plan["status"] == "profile_incompatible"
    assert plan["assessment_profile_compatible"] is False
    assert plan["orchestration_context"]["operator_start_required"] is True
    assert plan["execution_gate"]["scope_mode"] == "scoped"


def test_caller_evidence_labels_do_not_satisfy_prerequisites() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-untrusted",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
        },
        operation_id="kubernetes.rbac_path_review",
        entry_point="kubernetes_cluster",
        inputs={"cluster_id": "cluster-untrusted"},
        evidence=[
            "kubernetes.inventory",
            "kubernetes.rbac_bindings",
            "kubernetes.audit_events",
        ],
    )
    assert plan["status"] == "needs_prerequisites"
    assert {item["key"] for item in plan["missing_prerequisites"]} == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
    }
    assert {item["key"] for item in plan["unverified_evidence_claims"]} == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
    }


def test_backward_branch_discloses_provider_entry_points_and_own_prerequisites() -> None:
    plan = build_operation_plan(
        engagement={"assessment_profile": "gray_box", "execution_impact_profile": "passive"},
        operation_id="kubernetes.rbac_path_review",
        entry_point="kubernetes_cluster",
        inputs={"cluster_id": "cluster-branch"},
    )
    providers = {
        item["operation"]["operation_id"]: item["operation"]
        for item in plan["suggested_branches"]
    }
    inventory = providers["kubernetes.inventory_import"]
    assert "kubernetes_cluster" in inventory["entry_points"]
    assert inventory["provider_missing_inputs"] == ["inventory_source"]
    audit = providers["kubernetes.audit_import"]
    assert audit["provider_missing_inputs"] == ["audit_source"]


@pytest.mark.parametrize(
    (
        "operation_id",
        "entry_point",
        "inputs",
        "evidence_key",
        "source_context_key",
        "impact_profile",
        "source_target",
        "expected_present",
    ),
    [
        (
            "network.service_inventory",
            "ip",
            {"target": "192.0.2.11"},
            "network.hosts",
            "target",
            "passive",
            "192.0.2.10",
            False,
        ),
        (
            "network.service_inventory",
            "ip",
            {"target": "192.0.2.11"},
            "network.hosts",
            "target",
            "passive",
            "192.0.2.11",
            True,
        ),
        (
            "web.endpoint_inventory",
            "web_url",
            {"base_url": "https://app.example.test"},
            "web.endpoints",
            "base_url",
            "low_impact",
            "https://other.example.test",
            False,
        ),
        (
            "web.endpoint_inventory",
            "web_url",
            {"base_url": "https://app.example.test"},
            "web.endpoints",
            "base_url",
            "low_impact",
            "https://app.example.test",
            True,
        ),
        (
            "source.sbom_import",
            "sbom",
            {"source_ref": "sbom:sha256:abc"},
            "source.components",
            "source_ref",
            "passive",
            "sbom:sha256:other",
            False,
        ),
        (
            "source.sbom_import",
            "sbom",
            {"source_ref": "sbom:sha256:abc"},
            "source.components",
            "source_ref",
            "passive",
            "sbom:sha256:abc",
            True,
        ),
    ],
)
def test_reviewed_evidence_is_bound_to_the_selected_operation_context(
    operation_id: str,
    entry_point: str,
    inputs: dict[str, str],
    evidence_key: str,
    source_context_key: str,
    impact_profile: str,
    source_target: str,
    expected_present: bool,
) -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-context-binding",
            "assessment_profile": "black_box",
            "execution_impact_profile": impact_profile,
            "operating_mode": "manual",
        },
        operation_id=operation_id,
        entry_point=entry_point,
        inputs=inputs,
        verified_evidence={
            evidence_key: {
                "resolver": "operator_reviewed_core_task_artifact",
                "sources": [{source_context_key: source_target, "integrity_verified": True}],
            },
        },
    )
    verified = {item["key"] for item in plan["verified_evidence"]}
    assert (evidence_key in verified) is expected_present

@pytest.mark.parametrize(
    ("operation_id", "entry_point", "evidence_key", "source_context_key"),
    [
        ("network.service_inventory", "ip", "network.hosts", "target"),
        ("web.endpoint_inventory", "web_url", "web.endpoints", "base_url"),
        ("source.sbom_import", "sbom", "source.components", "source_ref"),
    ],
)
def test_contextual_evidence_is_not_promoted_without_explicit_operation_context(
    operation_id: str,
    entry_point: str,
    evidence_key: str,
    source_context_key: str,
) -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-missing-context",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id=operation_id,
        entry_point=entry_point,
        inputs={},
        verified_evidence={
            evidence_key: {
                "resolver": "operator_reviewed_core_task_artifact",
                "sources": [
                    {source_context_key: "context-from-another-task", "integrity_verified": True}
                ],
            },
        },
    )
    verified = {item["key"] for item in plan["verified_evidence"]}
    assert evidence_key not in verified



def test_post_access_workflow_operations_form_evidence_driven_branches() -> None:
    operations = {
        item["operation_id"]: item for item in list_core_operations()
    }
    assert {
        "vulnerability.finding_review",
        "poc.engineering_review",
        "access.initial_access_readiness",
        "internal.environment_review",
        "privilege_escalation.path_review",
        "persistence.research_review",
        "post_exploitation.evidence_review",
        "lateral_movement.path_review",
        "cleanup.recovery_review",
        "report.evidence_synthesis",
    } <= set(operations)

    internal = build_operation_plan(
        engagement={
            "engagement_id": "engagement-post-access",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "assisted",
        },
        operation_id="internal.environment_review",
        entry_point="operator_evidence",
        inputs={"session_ref": "session-42"},
        verified_evidence={
            "access.session_observations": {
                "resolver": "operator_reviewed_core_task_artifact",
                "sources": [{"session_ref": "session-42"}],
            },
        },
    )
    assert internal["status"] == "ready_for_analysis"
    assert internal["expected_evidence"] == [
        "internal.host_inventory",
        "internal.network_inventory",
    ]
    candidates = {item["operation_id"]: item for item in internal["forward_candidates"]}
    assert {
        "privilege_escalation.path_review",
        "post_exploitation.evidence_review",
    } <= set(candidates)
    assert all(item["automatic_execution"] is False for item in candidates.values())
    assert internal["execution_gate"]["automatic_execution"] is False


def test_post_access_evidence_is_bound_to_session_context() -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-session-binding",
            "assessment_profile": "gray_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id="internal.environment_review",
        entry_point="operator_evidence",
        inputs={"session_ref": "session-current"},
        verified_evidence={
            "access.session_observations": {
                "resolver": "operator_reviewed_core_task_artifact",
                "sources": [{"session_ref": "session-from-another-task"}],
            },
        },
    )
    assert plan["status"] == "needs_prerequisites"
    assert {
        item["key"] for item in plan["missing_prerequisites"]
    } == {"access.session_observations"}



def test_campaign_refresh_re_evaluates_operations_against_verified_context() -> None:
    from vre.core.operations import build_campaign_operation_candidates

    engagement = {
        "engagement_id": "engagement-campaign-refresh",
        "assessment_profile": "gray_box",
        "execution_impact_profile": "passive",
        "operating_mode": "assisted",
        "scope_mode": "unscoped",
    }
    inputs = {
        "internal.environment_review": {"session_ref": "session-a"},
    }
    verified = {
        "access.session_observations": {
            "integrity_verified": True,
            "sources": [{"session_ref": "session-a"}],
        },
    }
    refreshed = build_campaign_operation_candidates(
        engagement=engagement,
        inputs_by_operation=inputs,
        verified_evidence=verified,
    )
    selected = next(
        item for item in refreshed["candidates"]
        if item["operation_id"] == "internal.environment_review"
    )
    assert selected["status"] == "ready_for_analysis"
    assert "internal.environment_review" in refreshed["ready_operations"]
    assert refreshed["automatic_task_creation"] is False
    assert refreshed["automatic_execution"] is False

    untrusted = build_campaign_operation_candidates(
        engagement=engagement,
        inputs_by_operation=inputs,
        evidence=["access.session_observations"],
    )
    selected_untrusted = next(
        item for item in untrusted["candidates"]
        if item["operation_id"] == "internal.environment_review"
    )
    assert selected_untrusted["status"] == "needs_prerequisites"
    assert {
        item["key"] for item in selected_untrusted["missing_prerequisites"]
    } == {"access.session_observations"}
