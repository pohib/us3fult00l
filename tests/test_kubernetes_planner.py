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
                    "missing_evidence": [
                        "observed authorization decision",
                        "credential possession",
                    ],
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
    assert all(
        item["evidence_gap_id"] in {gap["gap_id"] for gap in result["evidence_gaps"]}
        for item in result["recommendations"]
    )
    assert all(
        item["source_domain"].startswith("kubernetes_")
        for item in result["recommendations"]
    )

    coverage = result["coverage"]
    assert coverage["overall_status"] == "assessed_with_gaps"
    assert set(coverage["assessed_domains"]) == {
        "kubernetes_rbac",
        "kubernetes_controller_runtime",
    }
    assert "kubernetes_rbac" in coverage["domains_with_gaps"]
    assert "exhaustive" in coverage["interpretation"]
    assert all(
        gap["confirmation_status"] == "not_confirmed"
        and gap["status"] == "unresolved"
        and gap["source_type"] == "kubernetes_assessment"
        for gap in result["evidence_gaps"]
    )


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


def test_kubernetes_assessment_embeds_planner_output_from_current_rbac_snapshot() -> None:
    import json
    from datetime import UTC, datetime

    from vre.input.kubernetes import parse_kubernetes_inventory_json
    from vre.input.kubernetes_analysis import analyze_kubernetes_assessment

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000101",
                "name": "secret-reader",
                "namespace": "production",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["secrets"],
                "verbs": ["get"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000102",
                "name": "secret-reader-binding",
                "namespace": "production",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "secret-reader",
            },
            "subjects": [{"kind": "User", "name": "analyst"}],
        },
    ]
    previous = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="planner-integration"
    )
    current = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="planner-integration"
    )
    result = analyze_kubernetes_assessment(
        previous,
        current,
        (),
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    )

    planner = result["planner_analysis"]
    assert planner["planner"] == "deterministic_kubernetes_follow_up"
    assert planner["cluster_id"] == "planner-integration"
    assert planner["gap_count"] >= 1
    assert planner["findings_created"] is False
    assert planner["attack_graph_edges_created"] is False
    assert result["findings_created"] is False
    assert result["attack_graph_edges_created"] is False


def test_kubernetes_planner_does_not_claim_coverage_from_empty_evidence() -> None:
    analysis = _analysis()
    analysis["rbac_analysis"]["privilege_paths"] = []
    analysis["controller_analysis"]["chains"] = []

    result = build_kubernetes_follow_up_plan(analysis)

    assert result["gap_count"] == 0
    assert result["coverage"]["overall_status"] == "partial"
    assert all(
        item["status"] == "partial"
        and item["evidence_record_count"] == 0
        for item in result["coverage"]["dimensions"]
    )


def test_kubernetes_planner_creates_non_executable_gap_for_ambiguous_controller_ownership():
    analysis = _analysis()
    analysis["controller_ownership_analysis"] = {
        "current": {
            "object_count": 1,
            "controller_reference_count": 2,
            "items": [{
                "child_uid": "pod-ambiguous",
                "child_kind": "Pod",
                "child_name": "api",
                "namespace": "production",
                "status": "ambiguous_controller_references",
                "controller_owner_uid": None,
            }],
        },
    }

    result = build_kubernetes_follow_up_plan(analysis)

    ownership_gap = next(
        item for item in result["evidence_gaps"]
        if item["gap_type"] == "kubernetes_controller_ownership_resolution"
    )
    recommendation = next(
        item for item in result["recommendations"]
        if item["evidence_gap_id"] == ownership_gap["gap_id"]
    )
    assert result["ownership_gap_count"] == 1
    assert "kubernetes_controller_ownership" in result["coverage"]["assessed_domains"]
    assert ownership_gap["domain"] == "kubernetes_controller_ownership"
    assert ownership_gap["status"] == "unresolved"
    assert "one authoritative ownerReference" in ownership_gap["missing_evidence"][0]
    assert recommendation["tool_executable"] is False
    assert recommendation["command"].startswith("No command generated")
    assert result["findings_created"] is False
    assert result["attack_graph_edges_created"] is False


def test_kubernetes_planner_creates_gap_for_non_monotonic_audit_sequence():
    analysis = _analysis()
    analysis["controller_analysis"]["chains"] = [{
        "workload_uid": "workload-uid",
        "pod_uid": "pod-uid",
        "pod_name": "api-123",
        "namespace": "production",
        "missing_audit_objects": [],
        "sequence_assessment": "audit_sequence_not_monotonic",
        "audit_event_ids": ["later", "earlier"],
    }]

    result = build_kubernetes_follow_up_plan(analysis)

    gap = next(
        item for item in result["evidence_gaps"]
        if item["gap_type"] == "kubernetes_controller_runtime_correlation"
    )
    assert "monotonic ResponseComplete" in gap["missing_evidence"][0]
    assert gap["evidence_refs"]["sequence_assessment"] == "audit_sequence_not_monotonic"
    assert gap["evidence_refs"]["audit_event_ids"] == ["later", "earlier"]
    recommendation = next(
        item for item in result["recommendations"]
        if item["evidence_gap_id"] == gap["gap_id"]
    )
    assert "not ordered consistently" in recommendation["reason"]
    assert recommendation["tool_executable"] is False


def test_kubernetes_planner_tracks_workload_service_account_grant_changes():
    analysis = _analysis()
    analysis["workload_service_account_analysis"] = {
        "items": [{
            "workload_uid": "deployment-uid",
            "workload_kind": "Deployment",
            "workload_name": "api",
            "namespace": "production",
            "related_service_account_rbac_deltas": [{
                "service_account_ref": "production/api-runtime",
                "grant_changes": [{
                    "status": "added",
                    "identity": ["binding-uid", "ServiceAccount", "api-runtime"],
                    "previous": None,
                    "current": {
                        "binding_uid": "binding-uid",
                        "role_uid": "role-uid",
                    },
                }],
            }],
        }],
    }

    result = build_kubernetes_follow_up_plan(analysis)

    gap = next(
        item for item in result["evidence_gaps"]
        if item["gap_type"] == "kubernetes_workload_service_account_rbac_change"
    )
    recommendation = next(
        item for item in result["recommendations"]
        if item["evidence_gap_id"] == gap["gap_id"]
    )
    assert result["service_account_gap_count"] == 1
    assert gap["domain"] == "kubernetes_workload_service_account_rbac"
    assert gap["actor"] == "production/api-runtime"
    assert gap["target"] == "Deployment:api"
    assert gap["evidence_refs"]["binding_uids"] == ["binding-uid"]
    assert gap["evidence_refs"]["role_uids"] == ["role-uid"]
    assert "effective authorization" in " ".join(gap["missing_evidence"])
    assert recommendation["tool_executable"] is False
    assert "No command generated" in recommendation["command"]
    assert result["findings_created"] is False
    assert result["attack_graph_edges_created"] is False


def test_kubernetes_planner_ignores_removed_workload_service_account_grants():
    analysis = _analysis()
    analysis["workload_service_account_analysis"] = {
        "items": [{
            "workload_uid": "deployment-uid",
            "workload_kind": "Deployment",
            "workload_name": "api",
            "namespace": "production",
            "related_service_account_rbac_deltas": [{
                "service_account_ref": "production/api-runtime",
                "grant_changes": [{
                    "status": "removed",
                    "identity": ["binding-uid"],
                    "previous": {"binding_uid": "binding-uid"},
                    "current": None,
                }],
            }],
        }],
    }

    result = build_kubernetes_follow_up_plan(analysis)

    assert result["service_account_gap_count"] == 0
    assert not any(
        item["gap_type"] == "kubernetes_workload_service_account_rbac_change"
        for item in result["evidence_gaps"]
    )

def test_kubernetes_planner_counts_reviewed_workloads_without_grant_deltas() -> None:
    analysis = _analysis()
    analysis["workload_service_account_analysis"] = {
        "workload_count": 1,
        "items": [{
            "workload_uid": "deployment-uid",
            "workload_kind": "Deployment",
            "workload_name": "api",
            "namespace": "production",
            "related_service_account_rbac_deltas": [],
        }],
    }

    result = build_kubernetes_follow_up_plan(analysis)

    dimension = next(
        item for item in result["coverage"]["dimensions"]
        if item["domain"] == "kubernetes_workload_service_account_rbac"
    )
    assert dimension["evidence_record_count"] == 1
    assert dimension["status"] == "assessed"
    assert result["coverage"]["overall_status"] == "assessed_with_gaps"
\n