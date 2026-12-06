"""Tests for Kubernetes inventory parsing and evidence minimization."""

import json

import pytest

from vre.core.exceptions import ScanParseError
from vre.input.kubernetes import parse_kubernetes_inventory_json


def test_kubernetes_list_parser_preserves_uid_and_redacts_sensitive_labels() -> None:
    uid = "00000000-0000-0000-0000-000000000001"
    raw = json.dumps({"apiVersion": "v1", "kind": "List", "items": [{
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "uid": uid, "name": "api", "namespace": "default",
            "labels": {"app": "api", "api-token": "sensitive"},
        },
        "spec": {
            "containers": [{
                "name": "api", "image": "api:latest",
                "env": [{"name": "PASSWORD", "value": "not-retained"}],
                "volumeMounts": [{"name": "secret", "mountPath": "/run/secrets"}],
            }],
        },
        "status": {"containerStatuses": [{
            "name": "api", "imageID": "docker-pullable://registry.example.test/api@sha256:"
            + "a" * 64, "ready": True,
        }]},
    }]})
    result = parse_kubernetes_inventory_json(raw, cluster_id="cluster-1")
    pod = result.objects[0]
    assert pod.uid == uid
    assert pod.labels["api-token"] == "[REDACTED]"
    assert pod.containers[0].image == "api:latest"
    assert pod.containers[0].image_id.endswith("a" * 64)
    serialized = result.model_dump_json()
    assert "not-retained" not in serialized
    assert "volumeMounts" not in serialized


def test_kubernetes_parser_rejects_duplicate_uids_and_bad_json() -> None:
    obj = {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "uid": "00000000-0000-0000-0000-000000000001", "name": "default"
    }}
    with pytest.raises(ScanParseError, match="duplicate object UID"):
        parse_kubernetes_inventory_json(json.dumps([obj, obj]), cluster_id="cluster-1")
    with pytest.raises(ScanParseError, match="Invalid Kubernetes inventory JSON"):
        parse_kubernetes_inventory_json("{", cluster_id="cluster-1")


def test_kubernetes_parser_accepts_typed_resource_list_envelopes() -> None:
    raw = json.dumps({
        "apiVersion": "v1",
        "kind": "NamespaceList",
        "items": [{
            "apiVersion": "v1", "kind": "Namespace", "metadata": {
                "uid": "00000000-0000-0000-0000-000000000021", "name": "default"
            }
        }],
    })
    result = parse_kubernetes_inventory_json(raw, cluster_id="cluster-typed-list")
    assert result.objects[0].kind == "Namespace"




def test_kubernetes_rbac_parser_preserves_rules_subjects_and_role_refs() -> None:
    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000031",
                "name": "read-secrets",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["secrets"],
                "verbs": ["get", "list"],
                "resourceNames": ["production-config"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000032",
                "name": "bind-read-secrets",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "read-secrets",
            },
            "subjects": [
                {"kind": "User", "name": "auditor"},
                {"kind": "Group", "name": "ops"},
                {"kind": "ServiceAccount", "name": "automation", "namespace": "default"},
            ],
        },
        {
            "kind": "ServiceAccount",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000033",
                "name": "automation",
                "namespace": "default",
            },
            "secrets": [{"name": "legacy-token"}],
            "imagePullSecrets": [{"name": "registry-auth"}],
            "automountServiceAccountToken": False,
        },
    ]
    parsed = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="rbac-cluster")
    role, binding, account = parsed.objects
    assert role.rbac_rules == [{
        "apiGroups": [""],
        "resources": ["secrets"],
        "verbs": ["get", "list"],
        "resourceNames": ["production-config"],
    }]
    assert binding.role_ref == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "ClusterRole",
        "name": "read-secrets",
    }
    assert [item["kind"] for item in binding.rbac_subjects] == [
        "User", "Group", "ServiceAccount"
    ]
    assert account.spec == {
        "automountServiceAccountToken": False,
        "image_pull_secret_names": ["registry-auth"],
    }
    serialized = parsed.model_dump_json()
    assert "legacy-token" not in serialized


def test_kubernetes_rbac_parser_does_not_accept_invalid_role_refs_or_subjects() -> None:
    binding = {
        "kind": "RoleBinding",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000041",
            "name": "invalid-binding",
            "namespace": "default",
        },
        "roleRef": {"kind": "Secret", "name": "ignored", "apiGroup": "bad"},
        "subjects": [
            {"kind": "ServiceAccount", "name": "valid", "namespace": "default"},
            {"kind": "Unknown", "name": "ignored"},
            {"kind": "User", "name": ""},
        ],
    }
    parsed = parse_kubernetes_inventory_json(json.dumps(binding), cluster_id="rbac-cluster")
    assert parsed.objects[0].role_ref == {}
    assert parsed.objects[0].rbac_subjects == [
        {"kind": "ServiceAccount", "name": "valid", "namespace": "default"}
    ]



def test_kubernetes_rbac_analyzer_resolves_explicit_grants_and_risk_indicators() -> None:
    from vre.input.kubernetes import parse_kubernetes_inventory_json
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_rbac,
        grant_allows_resource,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000061",
                "name": "secret-auditor",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["secrets"],
                "resourceNames": ["production-config"],
                "verbs": ["get"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000062",
                "name": "auditor-binding",
                "namespace": "payments",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "secret-auditor",
            },
            "subjects": [{"kind": "User", "name": "auditor"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="analysis-cluster"
    )
    grants = analyze_kubernetes_rbac(inventory)
    assert len(grants) == 1
    grant = grants[0]
    assert grant.risk_indicators == ("read_secrets",)
    assert grant_allows_resource(
        grant, verb="get", api_group="", resource="secrets",
        namespace="payments", resource_name="production-config",
    )
    assert not grant_allows_resource(
        grant, verb="get", api_group="", resource="secrets",
        namespace="other", resource_name="production-config",
    )
    assert not grant_allows_resource(
        grant, verb="get", api_group="", resource="secrets",
        namespace="payments", resource_name="another-secret",
    )
    assert not grant_allows_resource(
        grant, verb="list", api_group="", resource="secrets",
        namespace="payments", resource_name="production-config",
    )


def test_kubernetes_rbac_analyzer_does_not_infer_missing_role_or_subject_access() -> None:
    from vre.input.kubernetes import parse_kubernetes_inventory_json
    from vre.input.kubernetes_rbac import analyze_kubernetes_rbac

    binding = {
        "kind": "ClusterRoleBinding",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000071",
            "name": "unresolved",
        },
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "not-imported",
        },
        "subjects": [{"kind": "ServiceAccount", "name": "missing", "namespace": "default"}],
    }
    inventory = parse_kubernetes_inventory_json(
        json.dumps(binding), cluster_id="analysis-cluster"
    )
    assert analyze_kubernetes_rbac(inventory) == []


def test_kubernetes_privilege_paths_respect_namespace_and_record_evidence() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )
    objects = [
        {"kind": "Role", "metadata": {"uid": "00000000-0000-0000-0000-000000000101",
         "name": "pod-builder", "namespace": "team-a"},
         "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]},
        {"kind": "RoleBinding", "metadata": {"uid": "00000000-0000-0000-0000-000000000102",
         "name": "builder-binding", "namespace": "team-a"},
         "roleRef": {
             "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-builder",
         },
         "subjects": [{"kind": "ServiceAccount", "name": "builder", "namespace": "team-a"}]},
        {"kind": "ServiceAccount", "metadata": {"uid": "00000000-0000-0000-0000-000000000103",
         "name": "target", "namespace": "team-a"}},
        {"kind": "ServiceAccount", "metadata": {"uid": "00000000-0000-0000-0000-000000000104",
         "name": "outside", "namespace": "team-b"}},
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="paths")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    candidates = [p for p in paths if p.path_kind == "pod_creation_with_service_account"]
    assert len(candidates) == 1
    path = candidates[0]
    assert (path.actor_name, path.actor_namespace) == ("builder", "team-a")
    assert (path.target_name, path.target_namespace) == ("target", "team-a")
    assert path.binding_uid == objects[1]["metadata"]["uid"]
    assert path.role_uid == objects[0]["metadata"]["uid"]
    assert path.status == "potential"
    assert "admission policy decision" in path.missing_evidence


def test_kubernetes_tokenrequest_paths_obey_exact_resource_names() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )
    objects = [
        {"kind": "Role", "metadata": {"uid": "00000000-0000-0000-0000-000000000111",
         "name": "token-requester", "namespace": "payments"},
         "rules": [{"apiGroups": [""], "resources": ["serviceaccounts/token"],
                    "resourceNames": ["billing-api"], "verbs": ["create"]}]},
        {"kind": "RoleBinding", "metadata": {"uid": "00000000-0000-0000-0000-000000000112",
         "name": "token-binding", "namespace": "payments"},
         "roleRef": {
             "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "token-requester",
         },
         "subjects": [{"kind": "ServiceAccount", "name": "runner", "namespace": "payments"}]},
        {"kind": "ServiceAccount", "metadata": {"uid": "00000000-0000-0000-0000-000000000113",
         "name": "billing-api", "namespace": "payments"}},
        {"kind": "ServiceAccount", "metadata": {"uid": "00000000-0000-0000-0000-000000000114",
         "name": "other", "namespace": "payments"}},
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="token-path")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    token_paths = [p for p in paths if p.path_kind == "service_account_token_request"]
    assert [p.target_name for p in token_paths] == ["billing-api"]
    assert token_paths[0].status == "potential"
    assert "successful authentication with the issued token" in token_paths[0].missing_evidence


def test_kubernetes_pod_exec_does_not_assume_service_account_token_mount() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )
    objects = [
        {"kind": "Role", "metadata": {"uid": "00000000-0000-0000-0000-000000000121",
         "name": "exec-role", "namespace": "default"},
         "rules": [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}]},
        {"kind": "RoleBinding", "metadata": {"uid": "00000000-0000-0000-0000-000000000122",
         "name": "exec-binding", "namespace": "default"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "exec-role"},
         "subjects": [{"kind": "ServiceAccount", "name": "operator", "namespace": "default"}]},
        {"kind": "ServiceAccount", "metadata": {"uid": "00000000-0000-0000-0000-000000000123",
         "name": "app", "namespace": "default"}, "automountServiceAccountToken": False},
        {"kind": "Pod", "metadata": {"uid": "00000000-0000-0000-0000-000000000124",
         "name": "app-0", "namespace": "default"}, "spec": {"serviceAccountName": "app"}},
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="exec-path")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    path = next(p for p in paths if p.path_kind == "pod_exec")
    assert "ServiceAccount token mount state: disabled." in path.conditions
    assert any("does not itself prove access" in item for item in path.conditions)


def test_kubernetes_pod_token_mount_pod_override_wins_and_unknown_is_explicit() -> None:
    from vre.input.kubernetes_rbac import _pod_token_state
    raw = [
        {"kind": "ServiceAccount", "metadata": {"uid": "00000000-0000-0000-0000-000000000131",
         "name": "app", "namespace": "default"}, "automountServiceAccountToken": False},
        {"kind": "Pod", "metadata": {"uid": "00000000-0000-0000-0000-000000000132",
         "name": "app-0", "namespace": "default"},
         "spec": {"serviceAccountName": "app", "automountServiceAccountToken": True}},
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(raw), cluster_id="mount")
    account, pod = inventory.objects
    state, missing = _pod_token_state(pod, {("default", "app"): account})
    assert state == "enabled" and missing == ()
    unknown_pod = pod.model_copy(update={"spec": {"serviceAccountName": "missing"}})
    unknown, missing = _pod_token_state(unknown_pod, {})
    assert unknown == "unknown_default_enabled"
    assert "referenced ServiceAccount object" in missing


def test_kubernetes_secret_read_path_is_not_labelled_privilege_escalation() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )
    objects = [
        {"kind": "Role", "metadata": {"uid": "00000000-0000-0000-0000-000000000141",
         "name": "secret-reader", "namespace": "default"},
         "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]},
        {"kind": "RoleBinding", "metadata": {"uid": "00000000-0000-0000-0000-000000000142",
         "name": "secret-binding", "namespace": "default"},
         "roleRef": {
             "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "secret-reader",
         },
         "subjects": [{"kind": "User", "name": "analyst"}]},
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="secret-path")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    path = next(p for p in paths if p.path_kind == "sensitive_secret_read")
    assert path.status == "potential"
    assert "not by itself proof of privilege escalation" in path.conditions[1]



def test_kubernetes_rbac_risk_indicators_require_correct_api_group_and_include_secret_list_watch() -> None:
    from vre.input.kubernetes_rbac import analyze_kubernetes_rbac

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000151",
                "name": "secret-auditor",
            },
            "rules": [
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["list", "watch"]},
                {"apiGroups": ["apps"], "resources": ["secrets"], "verbs": ["get"]},
            ],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000152",
                "name": "secret-auditor-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "secret-auditor",
            },
            "subjects": [{"kind": "User", "name": "auditor"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="rbac-groups")
    grants = analyze_kubernetes_rbac(inventory)
    assert grants[0].risk_indicators == ("read_secrets",)
    assert grants[1].risk_indicators == ()


def test_kubernetes_rbac_delete_only_is_not_a_privilege_increasing_binding_path() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000161",
                "name": "binding-cleaner",
            },
            "rules": [{
                "apiGroups": ["rbac.authorization.k8s.io"],
                "resources": ["rolebindings"],
                "verbs": ["delete"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000162",
                "name": "binding-cleaner-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "binding-cleaner",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="rbac-delete")
    grants = analyze_kubernetes_rbac(inventory)
    assert grants[0].risk_indicators == ()
    assert analyze_kubernetes_privilege_paths(inventory, grants) == []
