from __future__ import annotations

from vre.input.kubernetes_planner import build_kubernetes_follow_up_plan


def _analysis() -> dict[str, object]:
    return {
        "analysis_type": "kubernetes_inventory_rbac_temporal",
        "cluster_id": "cluster-test",
        "confirmation_status": "not_confirmed",
        "findings_created": False,
        "attack_graph_edges_created": False,
        "rbac_analysis": {
            "privilege_paths": [
                {
                    "path_kind": "read_secrets",
                    "status": "potential",
                    "actor_kind": "ServiceAccount",
                    "actor_name": "deployer",
                    "actor_namespace": "ops",
                    "target_kind": "Secret",
                    "target_name": None,
                    "target_namespace": "production",
                    "binding_uid": "binding-1",
                    "role_uid": "role-1",
                    "rule_index": 0,
                    "conditions": ["API server authorization must allow the request"],
                    "missing_evidence": ["observed authorization decision", "credential possession"],
                },
                {
                    "path_kind": "read_secrets",
                    "status": "potential",
                    "actor_kind": "ServiceAccount",
                    "actor_name": "deployer",
                    "actor_namespace": "ops",
                    "target_kind": "Secret",
                    "target_name": None,
                    "target_namespace": "production",
                    "binding_uid": "binding-2",
                    "role_uid": "role-2",
                    "rule_index": 1,
                    "conditions": ["admission and authorization configuration"],
                    "missing_evidence": ["observed authorization decision", "runtime identity"],
                },
                {
                    "path_kind": "pod_exec",
                    "status": "confirmed",
                    "actor_kind": "User",
                    "actor_name": "operator",
                    "actor_namespace": None,
                    "target_kind": "Pod",
                    "target_name": "api",
                    "target_namespace": "production",
                    "binding_uid": "binding-3",
                    "role_uid": "role-3",
                    "rule_index": 0,
                    "conditions": [],
                    "missing_evidence": ["must not be planned"],
                },
            ],
        },
        "controller_analysis": {
            "chains": [
                {
                    "workload_uid": "workload-uid",
                    "pod_uid": "pod-uid",
                    "pod_name": "api-123",
                    "namespace": "production",
                    "missing_audit_objects": ["successful exact-UID ReplicaSet creation event"],
                },
                {
                    "workload_uid": "complete-workload",
                    "pod_uid": "complete-pod",
                    "pod_name": "api-456",
                    "namespace": "production",
                    "missing_audit_objects": [],
                },
            ],
        },
    }


def test_kubernetes_planner_turns_only_potential_paths_into_evidence_gaps() -> None:
    result = build_kubernetes_follow_up_plan(_analysis())

    assert result["cluster_id"] == "cluster-test"
    assert result["gap_count"] == 2
    assert result["recommendation_count"] == 2
    assert result["temporal_gap_count"] == 1

    rbac_gap = next(
        item for item in result["evidence_gaps"]
        if item["gap_type"] == "kubernetes_privilege_path_validation"
    )
    assert rbac_gap["path_kind"] == "read_secrets"
    assert rbac_gap["status"] == "unresolved"
    assert rbac_gap["confirmation_status"] == "not_confirmed"
    assert rbac_gap["evidence_refs"]["binding_uids"] == ["binding-1", "binding-2"]
    assert "credential possession" in rbac_gap["missing_evidence"]
    assert "runtime identity" in rbac_gap["missing_evidence"]

    assert result["execution"] == {
        "commands_generated": False,
        "tasks_created": False,
        "actions_executed": False,
    }
    assert result["findings_created"] is False
    assert result["attack_graph_edges_created"] is False
    assert all(item["tool_executable"] is False for item in result["recommendations"])
    assert all("No command generated" in item["command"] for item in result["recommendations"])


def test_kubernetes_planner_is_deterministic_and_rejects_invalid_confirmation_state() -> None:
    analysis = _analysis()
    assert build_kubernetes_follow_up_plan(analysis) == build_kubernetes_follow_up_plan(analysis)

    analysis["confirmation_status"] = "confirmed"
    try:
        build_kubernetes_follow_up_plan(analysis)
    except ValueError as exc:
        assert "confirmation state" in str(exc)
    else:
        raise AssertionError("confirmed analysis must not be accepted as planner input")


def test_kubernetes_planner_rejects_non_kubernetes_analysis() -> None:
    try:
        build_kubernetes_follow_up_plan({"analysis_type": "other"})
    except ValueError as exc:
        assert "Unsupported analysis type" in str(exc)
    else:
        raise AssertionError("unsupported analysis must be rejected")
