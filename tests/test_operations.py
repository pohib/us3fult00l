from __future__ import annotations

import pytest

from vre.core.operations import build_operation_plan, list_core_operations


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


def test_operation_plan_rejects_wrong_entry_point_and_impact_profile() -> None:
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
    assert blocked["status"] == "impact_profile_blocked"
    assert blocked["impact_profile_allows_action"] is False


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
    ("source_target", "expected_count"),
    [("192.0.2.10", 0), ("192.0.2.11", 1)],
)
def test_network_evidence_is_bound_to_the_selected_target(
    source_target: str, expected_count: int
) -> None:
    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-target-binding",
            "assessment_profile": "black_box",
            "execution_impact_profile": "passive",
            "operating_mode": "manual",
        },
        operation_id="network.service_inventory",
        entry_point="ip",
        inputs={"target": "192.0.2.11"},
        verified_evidence={
            "network.hosts": {
                "resolver": "operator_reviewed_core_task_artifact",
                "sources": [{"target": source_target, "integrity_verified": True}],
            },
        },
    )
    verified = {item["key"] for item in plan["verified_evidence"]}
    assert ("network.hosts" in verified) is (expected_count == 1)
