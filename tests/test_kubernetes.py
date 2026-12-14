"""Tests for Kubernetes inventory parsing and evidence minimization."""

import json

import pytest

from vre.core.exceptions import ScanParseError
from vre.input.kubernetes import (
    diff_kubernetes_workload_templates,
    parse_kubernetes_inventory_json,
)
from vre.input.kubernetes_analysis import diff_kubernetes_rbac_analysis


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



def test_kubernetes_rbac_risk_indicators_validate_api_group_and_secret_verbs() -> None:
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


def test_kubernetes_rbac_resource_names_follow_create_and_subresource_semantics() -> None:
    from vre.input.kubernetes_rbac import analyze_kubernetes_rbac, grant_allows_resource

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000171",
                "name": "named-create",
                "namespace": "team-a",
            },
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["pods"],
                    "resourceNames": ["fixed-pod"],
                    "verbs": ["create"],
                },
                {
                    "apiGroups": [""],
                    "resources": ["serviceaccounts/token"],
                    "resourceNames": ["fixed-account"],
                    "verbs": ["create"],
                },
            ],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000172",
                "name": "named-create-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "named-create",
            },
            "subjects": [{"kind": "User", "name": "builder"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="resource-name")
    grants = analyze_kubernetes_rbac(inventory)
    pod_grant, token_grant = grants
    assert grant_allows_resource(
        pod_grant, verb="create", api_group="", resource="pods",
        namespace="team-a",
    )
    assert grant_allows_resource(
        token_grant, verb="create", api_group="", resource="serviceaccounts/token",
        namespace="team-a", resource_name="fixed-account",
    )
    assert not grant_allows_resource(
        token_grant, verb="create", api_group="", resource="serviceaccounts/token",
        namespace="team-a", resource_name="other-account",
    )
    assert not grant_allows_resource(
        token_grant, verb="create", api_group="", resource="serviceaccounts/token",
        namespace="team-a",
    )


def test_rolebinding_cannot_create_cluster_scoped_rbac_mutation_candidates() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000181",
                "name": "cluster-role-editor",
            },
            "rules": [{
                "apiGroups": ["rbac.authorization.k8s.io"],
                "resources": ["roles", "clusterroles", "rolebindings", "clusterrolebindings"],
                "verbs": ["create", "update", "patch", "bind", "escalate"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000182",
                "name": "cluster-role-editor-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "cluster-role-editor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="rolebinding-scope")
    grants = analyze_kubernetes_rbac(inventory)
    paths = analyze_kubernetes_privilege_paths(inventory, grants)
    assert {
        (path.path_kind, path.target_kind, path.target_namespace)
        for path in paths
    } == {
        ("rbac_role_mutation", "Role", "team-a"),
        ("rbac_binding_mutation", "RoleBinding", "team-a"),
        ("rbac_bind", "Role", "team-a"),
        ("rbac_escalate", "Role", "team-a"),
    }


def test_clusterrolebinding_rbac_mutation_candidates_keep_target_resource_kinds_distinct() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000191",
                "name": "rbac-admin",
            },
            "rules": [{
                "apiGroups": ["rbac.authorization.k8s.io"],
                "resources": ["roles", "clusterroles", "rolebindings", "clusterrolebindings"],
                "verbs": ["create", "update", "patch", "bind", "escalate"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000192",
                "name": "rbac-admin-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "rbac-admin",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="clusterrole-scope")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    target_pairs = {
        (path.path_kind, path.target_kind)
        for path in paths
    }
    assert target_pairs == {
        ("rbac_role_mutation", "Role"),
        ("rbac_role_mutation", "ClusterRole"),
        ("rbac_binding_mutation", "RoleBinding"),
        ("rbac_binding_mutation", "ClusterRoleBinding"),
        ("rbac_bind", "Role"),
        ("rbac_bind", "ClusterRole"),
        ("rbac_escalate", "Role"),
        ("rbac_escalate", "ClusterRole"),
    }


def test_kubernetes_rbac_mutation_paths_preserve_resource_name_targets() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000221",
                "name": "named-rbac-editor",
            },
            "rules": [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["roles"],
                    "resourceNames": ["payments-admin"],
                    "verbs": ["create", "update", "bind"],
                },
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["rolebindings"],
                    "resourceNames": ["payments-binding"],
                    "verbs": ["create", "patch"],
                },
            ],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000222",
                "name": "named-rbac-editor-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "named-rbac-editor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="named-rbac")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    role_mutations = [path for path in paths if path.path_kind == "rbac_role_mutation"]
    role_binds = [path for path in paths if path.path_kind == "rbac_bind"]
    binding_mutations = [path for path in paths if path.path_kind == "rbac_binding_mutation"]
    assert [(path.target_name, path.required_permissions) for path in role_mutations] == [
        (None, ("create roles",)),
        ("payments-admin", ("update roles",)),
    ]
    assert [path.target_name for path in role_binds] == ["payments-admin"]
    assert [(path.target_name, path.required_permissions) for path in binding_mutations] == [
        (None, ("create rolebindings",)),
        ("payments-binding", ("patch rolebindings",)),
    ]


def test_kubernetes_legacy_impersonation_respects_cluster_and_namespace_scope() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000231",
                "name": "identity-impersonator",
                "namespace": "team-a",
            },
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["users"],
                    "resourceNames": ["alice"],
                    "verbs": ["impersonate"],
                },
                {
                    "apiGroups": [""],
                    "resources": ["groups"],
                    "resourceNames": ["admins"],
                    "verbs": ["impersonate"],
                },
                {
                    "apiGroups": [""],
                    "resources": ["serviceaccounts"],
                    "resourceNames": ["app-sa"],
                    "verbs": ["impersonate"],
                },
            ],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000232",
                "name": "identity-impersonator-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "identity-impersonator",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "ServiceAccount",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000233",
                "name": "app-sa",
                "namespace": "team-a",
            },
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="legacy-impersonation"
    )
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    assert [(path.target_kind, path.target_name, path.target_namespace) for path in paths] == [
        ("ServiceAccount", "app-sa", "team-a"),
    ]


def test_kubernetes_constrained_impersonation_uses_authentication_api_group() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000241",
                "name": "constrained-user-impersonator",
            },
            "rules": [
                {
                    "apiGroups": ["authentication.k8s.io"],
                    "resources": ["users"],
                    "resourceNames": ["alice@example.test"],
                    "verbs": ["impersonate:user-info"],
                },
                {
                    "apiGroups": ["authentication.k8s.io"],
                    "resources": ["groups"],
                    "resourceNames": ["developers"],
                    "verbs": ["impersonate:user-info"],
                },
                {
                    "apiGroups": ["authentication.k8s.io"],
                    "resources": ["users"],
                    "verbs": ["impersonate-on:user-info:list"],
                },
            ],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000242",
                "name": "constrained-user-impersonator-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "constrained-user-impersonator",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000243",
                "name": "constrained-sa-impersonator",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": ["authentication.k8s.io"],
                "resources": ["serviceaccounts"],
                "resourceNames": ["app-sa"],
                "verbs": ["impersonate:serviceaccount"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000244",
                "name": "constrained-sa-impersonator-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "constrained-sa-impersonator",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    objects.append({
        "kind": "ServiceAccount",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000245",
            "name": "app-sa",
            "namespace": "production",
        },
    })
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="constrained-impersonation"
    )
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    assert {
        (path.target_kind, path.target_name, path.target_namespace)
        for path in paths
    } == {
        ("User", "alice@example.test", None),
        ("Group", "developers", None),
        ("ServiceAccount", "app-sa", None),
    }
    assert all(
        any("Constrained impersonation" in condition for condition in path.conditions)
        for path in paths
    )


def test_kubernetes_serviceaccount_impersonation_without_inventory_keeps_namespace() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000251",
                "name": "sa-impersonator",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["serviceaccounts"],
                "verbs": ["impersonate"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000252",
                "name": "sa-impersonator-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "sa-impersonator",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="sa-impersonation")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    assert len(paths) == 1
    assert paths[0].target_kind == "ServiceAccount"
    assert paths[0].target_name is None
    assert paths[0].target_namespace == "team-a"


def test_kubernetes_named_paths_keep_resource_names_when_targets_are_not_imported() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000261",
                "name": "token-requester",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["serviceaccounts/token"],
                "resourceNames": ["missing-sa"],
                "verbs": ["create"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000262",
                "name": "token-requester-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "token-requester",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000263",
                "name": "pod-executor",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods/exec"],
                "resourceNames": ["missing-pod"],
                "verbs": ["create"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000264",
                "name": "pod-executor-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "pod-executor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000265",
                "name": "secret-reader",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["secrets"],
                "resourceNames": ["secret-a"],
                "verbs": ["get", "list", "watch"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000266",
                "name": "secret-reader-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "secret-reader",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="named-targets")
    paths = analyze_kubernetes_privilege_paths(inventory, analyze_kubernetes_rbac(inventory))
    by_kind = {path.path_kind: path for path in paths}
    assert by_kind["service_account_token_request"].target_name == "missing-sa"
    assert by_kind["service_account_token_request"].target_namespace == "team-a"
    assert by_kind["pod_exec"].target_name == "missing-pod"
    assert by_kind["pod_exec"].target_namespace == "team-a"
    secret_path = by_kind["sensitive_secret_read"]
    assert secret_path.target_name == "secret-a"
    assert secret_path.target_namespace == "team-a"
    assert secret_path.required_permissions == (
        "get secrets (core API group)",
        "list secrets (core API group)",
        "watch secrets (core API group)",
    )
    assert any("metadata.name field selector" in item for item in secret_path.conditions)


def test_kubernetes_ephemeral_container_injection_respects_subresource_and_resource_names() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000301",
                "name": "debugger",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods/ephemeralcontainers"],
                "resourceNames": ["api-0"],
                "verbs": ["patch"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000302",
                "name": "debugger-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "debugger",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        *[
            {
                "kind": "Pod",
                "metadata": {
                    "uid": uid,
                    "name": name,
                    "namespace": namespace,
                },
                "spec": {},
            }
            for uid, name, namespace in (
                ("00000000-0000-0000-0000-000000000303", "api-0", "team-a"),
                ("00000000-0000-0000-0000-000000000304", "api-1", "team-a"),
                ("00000000-0000-0000-0000-000000000305", "api-0", "team-b"),
            )
        ],
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="ephemeral-container-scope"
    )
    grants = analyze_kubernetes_rbac(inventory)
    paths = analyze_kubernetes_privilege_paths(inventory, grants)

    assert grants[0].risk_indicators == ("pod_ephemeral_container_injection",)
    candidates = [
        path for path in paths
        if path.path_kind == "pod_ephemeral_container_injection"
    ]
    assert [
        (path.target_name, path.target_namespace, path.required_permissions)
        for path in candidates
    ] == [
        (
            "api-0",
            "team-a",
            ("patch pods/ephemeralcontainers (core API group)",),
        )
    ]
    assert candidates[0].status == "potential"
    assert "successful container start and resulting access" in (
        candidates[0].missing_evidence
    )


def test_kubernetes_ephemeral_container_without_pod_inventory_keeps_named_target() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000311",
                "name": "debugger",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods/ephemeralcontainers"],
                "resourceNames": ["payments-api"],
                "verbs": ["update", "patch"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000312",
                "name": "debugger-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "debugger",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="ephemeral-container-unknown"
    )
    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )
    candidates = [
        path for path in paths
        if path.path_kind == "pod_ephemeral_container_injection"
    ]
    assert len(candidates) == 1
    assert candidates[0].target_name == "payments-api"
    assert candidates[0].target_namespace is None
    assert candidates[0].required_permissions == (
        "update pods/ephemeralcontainers (core API group)",
        "patch pods/ephemeralcontainers (core API group)",
    )



def test_kubernetes_constrained_impersonation_pairs_exact_subject_and_action_scope() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000321",
                "name": "identity-grant",
            },
            "rules": [{
                "apiGroups": ["authentication.k8s.io"],
                "resources": ["users"],
                "resourceNames": ["alice@example.test"],
                "verbs": ["impersonate:user-info"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000322",
                "name": "identity-grant-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "identity-grant",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000323",
                "name": "action-grant",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods"],
                "resourceNames": ["pod-a"],
                "verbs": ["impersonate-on:user-info:list", "impersonate-on:user-info:watch"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000324",
                "name": "action-grant-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "action-grant",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000327",
                "name": "out-of-namespace-action-grant",
                "namespace": "team-b",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods"],
                "verbs": ["impersonate-on:user-info:list"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000328",
                "name": "out-of-namespace-action-grant-binding",
                "namespace": "team-b",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "out-of-namespace-action-grant",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000325",
                "name": "unrelated-action-grant",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["secrets"],
                "verbs": ["impersonate-on:user-info:get"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000326",
                "name": "unrelated-action-grant-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "unrelated-action-grant",
            },
            "subjects": [{"kind": "User", "name": "different-operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="constrained-action-pairing"
    )
    grants = analyze_kubernetes_rbac(inventory)
    paths = analyze_kubernetes_privilege_paths(inventory, grants)
    candidates = [
        path for path in paths
        if path.path_kind == "constrained_impersonation_action"
    ]

    assert len(candidates) == 3
    assert {
        (path.target_name, path.action_resource, path.action_verb, path.action_namespace)
        for path in candidates
    } == {
        ("alice@example.test", "pods", "list", "team-a"),
        ("alice@example.test", "pods", "watch", "team-a"),
        ("alice@example.test", "pods", "list", "team-b"),
    }
    assert all(path.actor_name == "operator" for path in candidates)
    assert all(path.target_namespace is None for path in candidates)
    assert {
        path.action_binding_uid for path in candidates
    } == {
        "00000000-0000-0000-0000-000000000324",
        "00000000-0000-0000-0000-000000000328",
    }
    assert all(path.status == "potential" for path in candidates)
    assert {
        (path.action_namespace, path.action_resource_name)
        for path in candidates
    } == {("team-a", "pod-a"), ("team-b", None)}
    assert all(
        ("metadata.name field selector" in " ".join(path.conditions))
        == (path.action_resource_name is not None)
        for path in candidates
    )


def test_kubernetes_constrained_sa_identity_action_namespaces() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000331",
                "name": "serviceaccount-identity",
                "namespace": "default",
            },
            "rules": [{
                "apiGroups": ["authentication.k8s.io"],
                "resources": ["serviceaccounts"],
                "resourceNames": ["app-sa"],
                "verbs": ["impersonate:serviceaccount"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000332",
                "name": "serviceaccount-identity-binding",
                "namespace": "default",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "serviceaccount-identity",
            },
            "subjects": [{
                "kind": "ServiceAccount",
                "name": "deputy-controller",
                "namespace": "default",
            }],
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000333",
                "name": "deployment-action",
                "namespace": "production",
            },
            "rules": [{
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "resourceNames": ["deploy-a"],
                "verbs": [
                    "impersonate-on:serviceaccount:create",
                    "impersonate-on:serviceaccount:update",
                ],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000334",
                "name": "deployment-action-binding",
                "namespace": "production",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "deployment-action",
            },
            "subjects": [{
                "kind": "ServiceAccount",
                "name": "deputy-controller",
                "namespace": "default",
            }],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="constrained-sa-action-scope"
    )
    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )
    candidates = [
        path for path in paths
        if path.path_kind == "constrained_impersonation_action"
    ]

    assert len(candidates) == 2
    assert {
        (candidate.action_verb, candidate.action_resource_name)
        for candidate in candidates
    } == {("create", None), ("update", "deploy-a")}
    assert all(candidate.target_kind == "ServiceAccount" for candidate in candidates)
    assert all(candidate.target_name == "app-sa" for candidate in candidates)
    assert all(candidate.target_namespace is None for candidate in candidates)
    assert all(candidate.actor_namespace == "default" for candidate in candidates)
    assert all(candidate.action_resource == "deployments" for candidate in candidates)
    assert all(candidate.action_api_group == "apps" for candidate in candidates)
    assert all(candidate.action_namespace == "production" for candidate in candidates)


def test_kubernetes_nodes_proxy_get_is_sensitive_kubelet_access() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000341",
                "name": "node-proxy-reader",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["nodes/proxy"],
                "resourceNames": ["worker-a"],
                "verbs": ["get"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000342",
                "name": "node-proxy-reader-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "node-proxy-reader",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="node-proxy"
    )
    grants = analyze_kubernetes_rbac(inventory)
    candidates = [
        path for path in analyze_kubernetes_privilege_paths(inventory, grants)
        if path.path_kind == "kubelet_api_proxy_access"
    ]

    assert len(candidates) == 1
    assert candidates[0].target_kind == "Node"
    assert candidates[0].target_name == "worker-a"
    assert candidates[0].target_namespace is None
    assert candidates[0].required_permissions == (
        "get nodes/proxy (core API group)",
    )
    assert candidates[0].status == "potential"
    assert any("not read-only" in item for item in candidates[0].conditions)
    assert any("kubelet authentication" in item for item in candidates[0].missing_evidence)


def test_kubernetes_nodes_proxy_rolebinding_does_not_grant_cluster_node_access() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000351",
                "name": "node-proxy-reader",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["nodes/proxy"],
                "verbs": ["get"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000352",
                "name": "node-proxy-reader-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "node-proxy-reader",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="node-proxy-rolebinding"
    )
    grants = analyze_kubernetes_rbac(inventory)
    candidates = [
        path for path in analyze_kubernetes_privilege_paths(inventory, grants)
        if path.path_kind == "kubelet_api_proxy_access"
    ]

    assert candidates == []

def test_kubernetes_associated_node_impersonation_requires_service_account_subject() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000361",
                "name": "associated-node-identity",
            },
            "rules": [{
                "apiGroups": ["authentication.k8s.io"],
                "resources": ["nodes"],
                "resourceNames": ["worker-a"],
                "verbs": ["impersonate:associated-node"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000362",
                "name": "associated-node-user-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "associated-node-identity",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000363",
                "name": "associated-node-sa-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "associated-node-identity",
            },
            "subjects": [{
                "kind": "ServiceAccount",
                "name": "node-agent",
                "namespace": "system",
            }],
        },
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000364",
                "name": "associated-node-action",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods"],
                "verbs": ["impersonate-on:associated-node:list"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000365",
                "name": "associated-node-action-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "associated-node-action",
            },
            "subjects": [{
                "kind": "ServiceAccount",
                "name": "node-agent",
                "namespace": "system",
            }],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="associated-node-identity"
    )
    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )

    identity_paths = [
        path for path in paths if path.path_kind == "identity_impersonation"
    ]
    constrained_paths = [
        path for path in paths if path.path_kind == "constrained_impersonation_action"
    ]
    assert [(path.actor_kind, path.actor_name, path.target_name) for path in identity_paths] == [
        ("ServiceAccount", "node-agent", "worker-a"),
    ]
    assert [(path.actor_kind, path.actor_name, path.target_name) for path in constrained_paths] == [
        ("ServiceAccount", "node-agent", "worker-a"),
    ]
    assert any("node-name extra" in item for item in identity_paths[0].missing_evidence)
    assert any("node-name extra" in item for item in constrained_paths[0].missing_evidence)



def test_kubernetes_workload_pod_template_mutation_paths_preserve_resource_names() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Deployment",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000371",
                "name": "web",
                "namespace": "production",
            },
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app": "web"}},
                "template": {
                    "metadata": {"labels": {"app": "web"}},
                    "spec": {
                        "serviceAccountName": "web-runtime",
                        "containers": [{"name": "web", "image": "example/web:1"}],
                    },
                },
            },
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000372",
                "name": "workload-editor",
                "namespace": "production",
            },
            "rules": [{
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "resourceNames": ["web"],
                "verbs": ["create", "update", "patch"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000373",
                "name": "workload-editor-binding",
                "namespace": "production",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "workload-editor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="workload-template-control"
    )
    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )
    candidates = [
        path for path in paths
        if path.path_kind == "workload_pod_template_control"
    ]

    create_paths = [path for path in candidates if "create deployments" in
                    path.required_permissions[0]]
    update_paths = [
        path for path in candidates
        if any("update deployments" in permission for permission in path.required_permissions)
    ]
    patch_paths = [
        path for path in candidates
        if any("patch deployments" in permission for permission in path.required_permissions)
    ]

    assert len(create_paths) == 1
    assert create_paths[0].target_name is None
    assert create_paths[0].target_namespace == "production"
    assert len(update_paths) == 1
    assert len(patch_paths) == 1
    assert update_paths[0].target_name == "web"
    assert patch_paths[0].target_name == "web"
    assert all(path.status == "potential" for path in candidates)
    assert all("resulting Pod identity and runtime access" in path.missing_evidence
               for path in candidates)


def test_kubernetes_workload_template_control_respects_api_group_and_namespace() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000381",
                "name": "workload-editor",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "verbs": ["update", "patch"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000382",
                "name": "workload-editor-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "workload-editor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000383",
                "name": "wrong-api-group",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["deployments"],
                "verbs": ["create", "update", "patch"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000384",
                "name": "wrong-api-group-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "wrong-api-group",
            },
            "subjects": [{"kind": "User", "name": "other-operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="workload-template-scope"
    )
    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )

    assert [
        (path.actor_name, path.path_kind, path.target_namespace)
        for path in paths if path.path_kind == "workload_pod_template_control"
    ] == [
        ("operator", "workload_pod_template_control", "team-a"),
    ]



def test_kubernetes_workload_template_service_account_and_runtime_pod_correlation() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    deployment_uid = "00000000-0000-0000-0000-000000000391"
    replica_uid = "00000000-0000-0000-0000-000000000392"
    pod_uid = "00000000-0000-0000-0000-000000000393"
    objects = [
        {
            "kind": "Deployment",
            "metadata": {
                "uid": deployment_uid,
                "name": "api",
                "namespace": "production",
            },
            "spec": {
                "template": {
                    "spec": {
                        "serviceAccountName": "desired-runtime",
                        "automountServiceAccountToken": True,
                        "containers": [{
                            "name": "api",
                            "image": "example/api:1",
                            "env": [{"name": "TOKEN", "value": "must-not-be-retained"}],
                        }],
                    },
                },
            },
        },
        {
            "kind": "ReplicaSet",
            "metadata": {
                "uid": replica_uid,
                "name": "api-abc",
                "namespace": "production",
                "ownerReferences": [{
                    "uid": deployment_uid,
                    "kind": "Deployment",
                    "name": "api",
                    "controller": True,
                }],
            },
            "spec": {},
        },
        {
            "kind": "Pod",
            "metadata": {
                "uid": pod_uid,
                "name": "api-abc-xyz",
                "namespace": "production",
                "ownerReferences": [{
                    "uid": replica_uid,
                    "kind": "ReplicaSet",
                    "name": "api-abc",
                    "controller": True,
                }],
            },
            "spec": {
                "serviceAccountName": "actual-runtime",
                "containers": [{"name": "api", "image": "example/api:1"}],
            },
        },
        {
            "kind": "ServiceAccount",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000401",
                "name": "actual-runtime",
                "namespace": "production",
            },
            "automountServiceAccountToken": False,
        },
        {
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000394",
                "name": "workload-editor",
                "namespace": "production",
            },
            "rules": [{
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "resourceNames": ["api"],
                "verbs": ["update"],
            }],
        },
        {
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000395",
                "name": "workload-editor-binding",
                "namespace": "production",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "workload-editor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="workload-runtime-correlation"
    )
    serialized = inventory.model_dump_json()
    assert "must-not-be-retained" not in serialized

    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )
    candidate = next(
        path for path in paths
        if path.path_kind == "workload_pod_template_control"
    )
    assert candidate.configured_service_account_name == "desired-runtime"
    assert candidate.configured_automount_service_account_token is True
    assert candidate.observed_pod_uids == (pod_uid,)
    assert candidate.observed_pod_service_account_refs == ("production/actual-runtime",)
    assert candidate.observed_pod_token_mount_states == (f"{pod_uid}=disabled",)
    assert candidate.status == "potential"
    assert any("does not prove" in item for item in candidate.conditions)


def test_kubernetes_cronjob_template_service_account_is_extracted_from_job_template() -> None:
    obj = {
        "kind": "CronJob",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000396",
            "name": "nightly",
            "namespace": "production",
        },
        "spec": {
            "schedule": "0 2 * * *",
            "jobTemplate": {
                "spec": {
                    "template": {
                        "spec": {
                            "serviceAccountName": "batch-runtime",
                            "containers": [{"name": "job", "image": "example/job:1"}],
                        },
                    },
                },
            },
        },
    }
    inventory = parse_kubernetes_inventory_json(
        json.dumps(obj), cluster_id="cronjob-template"
    )
    assert inventory.objects[0].spec["template_service_account_name"] == "batch-runtime"


def test_kubernetes_cluster_role_workload_targets_span_namespaces() -> None:
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    objects = [
        {
            "kind": "ClusterRole",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000397",
                "name": "global-workload-editor",
            },
            "rules": [{
                "apiGroups": ["apps"],
                "resources": ["deployments"],
                "resourceNames": ["api"],
                "verbs": ["patch"],
            }],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000398",
                "name": "global-workload-editor-binding",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "global-workload-editor",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        *[
            {
                "kind": "Deployment",
                "metadata": {
                    "uid": uid,
                    "name": "api",
                    "namespace": namespace,
                },
                "spec": {"template": {"spec": {"serviceAccountName": "runtime"}}},
            }
            for uid, namespace in (
                ("00000000-0000-0000-0000-000000000399", "team-a"),
                ("00000000-0000-0000-0000-000000000400", "team-b"),
            )
        ],
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="cluster-role-workloads"
    )
    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )
    candidates = [
        path for path in paths
        if path.path_kind == "workload_pod_template_control"
    ]
    assert {(path.target_name, path.target_namespace) for path in candidates} == {
        ("api", "team-a"),
        ("api", "team-b"),
    }



def test_kubernetes_workload_template_snapshot_diff_tracks_identity_and_containers() -> None:
    uid = "00000000-0000-0000-0000-000000000411"

    def snapshot(
        *, resource_version: str, service_account: str, image: str,
        host_network: bool, run_as_non_root: bool,
    ):
        workload = {
            "kind": "Deployment",
            "metadata": {
                "uid": uid,
                "name": "api",
                "namespace": "production",
                "resourceVersion": resource_version,
            },
            "spec": {
                "template": {
                    "metadata": {
                        "labels": {
                            "app": "api",
                            "auth-token": "must-not-be-retained",
                        },
                    },
                    "spec": {
                        "serviceAccountName": service_account,
                        "automountServiceAccountToken": False,
                        "hostNetwork": host_network,
                        "securityContext": {
                            "runAsNonRoot": run_as_non_root, "runAsUser": 10001
                        },
                        "containers": [{
                            "name": "api",
                            "image": image,
                            "env": [{
                                "name": "DATABASE_PASSWORD",
                                "value": "must-not-be-retained",
                            }],
                        }],
                    },
                },
            },
        }
        return parse_kubernetes_inventory_json(
            json.dumps(workload), cluster_id="template-diff-cluster"
        )

    previous = snapshot(
        resource_version="10", service_account="api-readonly", image="example/api:1",
        host_network=False, run_as_non_root=True,
    )
    current = snapshot(
        resource_version="11", service_account="api-admin", image="example/api:2",
        host_network=True, run_as_non_root=False,
    )
    changes = diff_kubernetes_workload_templates(previous, current)

    assert len(changes) == 1
    change = changes[0]
    assert change.change_kind == "modified"
    assert change.workload_uid == uid
    assert change.previous_resource_version == "10"
    assert change.current_resource_version == "11"
    assert change.changed_fields == (
        "template_containers",
        "template_host_network",
        "template_security_context",
        "template_service_account_name",
    )
    assert change.previous_fingerprint != change.current_fingerprint
    assert "must-not-be-retained" not in json.dumps(change.__dict__)
    assert "must-not-be-retained" not in json.dumps(previous.objects[0].spec)
    assert previous.objects[0].spec["template_labels"]["auth-token"] == "[REDACTED]"
    assert previous.objects[0].spec["template_host_network"] is False
    assert previous.objects[0].spec["template_security_context"]["runAsNonRoot"] is True


def test_kubernetes_workload_template_snapshot_diff_ignores_resource_version_only() -> None:
    uid = "00000000-0000-0000-0000-000000000412"

    def snapshot(resource_version: str):
        return parse_kubernetes_inventory_json(json.dumps({
            "kind": "Deployment",
            "metadata": {
                "uid": uid,
                "name": "api",
                "namespace": "production",
                "resourceVersion": resource_version,
            },
            "spec": {
                "template": {
                    "spec": {
                        "serviceAccountName": "api-runtime",
                        "containers": [{"name": "api", "image": "example/api:1"}],
                    },
                },
            },
        }), cluster_id="template-diff-cluster")

    assert diff_kubernetes_workload_templates(
        snapshot("20"), snapshot("21")
    ) == ()


def test_kubernetes_workload_template_snapshot_diff_rejects_cross_cluster_input() -> None:
    first = parse_kubernetes_inventory_json(json.dumps({
        "kind": "Deployment",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000413",
            "name": "api",
            "namespace": "production",
        },
        "spec": {"template": {"spec": {"containers": []}}},
    }), cluster_id="cluster-a")
    second = parse_kubernetes_inventory_json(json.dumps({
        "kind": "Deployment",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000413",
            "name": "api",
            "namespace": "production",
        },
        "spec": {"template": {"spec": {"containers": []}}},
    }), cluster_id="cluster-b")

    with pytest.raises(ValueError, match="same cluster"):
        diff_kubernetes_workload_templates(first, second)



def test_kubernetes_workload_template_snapshot_diff_reports_added_and_removed_objects() -> None:
    def snapshot(*, include_deployment: bool):
        objects = [{
            "kind": "Deployment",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000414",
                "name": "api",
                "namespace": "production",
            },
            "spec": {"template": {"spec": {
                "containers": [{"name": "api", "image": "example/api:1"}],
            }}},
        }] if include_deployment else [{
            "kind": "Namespace",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000415",
                "name": "production",
            },
        }]
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="workload-lifecycle"
        )

    added = diff_kubernetes_workload_templates(
        snapshot(include_deployment=False), snapshot(include_deployment=True)
    )
    removed = diff_kubernetes_workload_templates(
        snapshot(include_deployment=True), snapshot(include_deployment=False)
    )
    assert len(added) == len(removed) == 1
    assert added[0].change_kind == "added"
    assert removed[0].change_kind == "removed"
    assert added[0].previous_fingerprint is None
    assert removed[0].current_fingerprint is None


def test_kubernetes_workload_runtime_correlation_uses_owner_uids_and_capture_window() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import correlate_kubernetes_workload_changes

    deployment_uid = "00000000-0000-0000-0000-000000000431"
    replica_uid = "00000000-0000-0000-0000-000000000432"
    old_pod_uid = "00000000-0000-0000-0000-000000000433"
    new_pod_uid = "00000000-0000-0000-0000-000000000434"

    def snapshot(*, service_account: str, include_new_pod: bool):
        objects = [
            {
                "kind": "Deployment",
                "metadata": {
                    "uid": deployment_uid, "name": "api", "namespace": "production",
                    "resourceVersion": "opaque-rv",
                },
                "spec": {"template": {"spec": {
                    "serviceAccountName": service_account,
                    "containers": [{"name": "api", "image": "example/api:2"}],
                }}},
            },
            {
                "kind": "ReplicaSet",
                "metadata": {
                    "uid": replica_uid, "name": "api-abc", "namespace": "production",
                    "ownerReferences": [{
                        "uid": deployment_uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {},
            },
            {
                "kind": "Pod",
                "metadata": {
                    "uid": old_pod_uid, "name": "api-old", "namespace": "production",
                    "creationTimestamp": "2026-12-06T04:00:00Z",
                    "ownerReferences": [{
                        "uid": replica_uid, "kind": "ReplicaSet", "name": "api-abc",
                        "controller": True,
                    }],
                },
                "spec": {"serviceAccountName": "api-readonly"},
            },
        ]
        if include_new_pod:
            objects.append({
                "kind": "Pod",
                "metadata": {
                    "uid": new_pod_uid, "name": "api-new", "namespace": "production",
                    "creationTimestamp": "2026-12-06T05:30:00Z",
                    "ownerReferences": [{
                        "uid": replica_uid, "kind": "ReplicaSet", "name": "api-abc",
                        "controller": True,
                    }],
                },
                "spec": {"serviceAccountName": "api-admin"},
            })
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="runtime-correlation"
        )

    previous = snapshot(service_account="api-readonly", include_new_pod=False)
    current = snapshot(service_account="api-admin", include_new_pod=True)
    correlations = correlate_kubernetes_workload_changes(
        previous,
        current,
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    )

    deployment = next(item for item in correlations if item.workload_uid == deployment_uid)
    assert deployment.previous_pod_uids == (old_pod_uid,)
    assert deployment.current_pod_uids == (old_pod_uid, new_pod_uid)
    assert deployment.newly_observed_pod_uids == (new_pod_uid,)
    assert deployment.retained_pod_uids == (old_pod_uid,)
    assert deployment.no_longer_observed_pod_uids == ()
    assert deployment.pod_creation_timing == (
        f"{new_pod_uid}=created_within_observation_window",
    )
    assert deployment.current_pod_service_account_refs == (
        f"{old_pod_uid}=production/api-readonly",
        f"{new_pod_uid}=production/api-admin",
    )
    assert deployment.runtime_service_account_comparisons == (
        f"{old_pod_uid}=differs",
        f"{new_pod_uid}=matches",
    )
    assert deployment.temporal_assessment == "created_within_window_order_ambiguous"
    assert deployment.causal_link_established is False


def test_kubernetes_workload_runtime_correlation_does_not_call_old_pods_new() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import correlate_kubernetes_workload_changes

    workload_uid = "00000000-0000-0000-0000-000000000441"
    pod_uid = "00000000-0000-0000-0000-000000000442"

    def snapshot(*, image: str, service_account: str):
        return parse_kubernetes_inventory_json(json.dumps([
            {
                "kind": "Deployment",
                "metadata": {
                    "uid": workload_uid, "name": "api", "namespace": "production",
                },
                "spec": {"template": {"spec": {
                    "serviceAccountName": service_account,
                    "containers": [{"name": "api", "image": image}],
                }}},
            },
            {
                "kind": "Pod",
                "metadata": {
                    "uid": pod_uid, "name": "api-0", "namespace": "production",
                    "creationTimestamp": "2026-12-06T03:00:00Z",
                    "ownerReferences": [{
                        "uid": workload_uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {"serviceAccountName": "api-runtime"},
            },
        ]), cluster_id="runtime-retained")

    previous = snapshot(image="example/api:1", service_account="api-runtime")
    current = snapshot(image="example/api:2", service_account="api-admin")
    correlations = correlate_kubernetes_workload_changes(
        previous,
        current,
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    )
    deployment = next(item for item in correlations if item.workload_uid == workload_uid)
    assert deployment.newly_observed_pod_uids == ()
    assert deployment.retained_pod_uids == (pod_uid,)
    assert deployment.temporal_assessment == "no_new_owned_pods_observed"


def test_kubernetes_workload_runtime_correlation_handles_gaps_and_naive_times() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import correlate_kubernetes_workload_changes

    workload_uid = "00000000-0000-0000-0000-000000000451"
    pod_uid = "00000000-0000-0000-0000-000000000452"

    def snapshot(*, include_pod: bool):
        objects = [{
            "kind": "Deployment",
            "metadata": {
                "uid": workload_uid, "name": "api", "namespace": "production",
            },
            "spec": {"template": {"spec": {
                "containers": [{
                    "name": "api",
                    "image": "example/api:2" if include_pod else "example/api:1",
                }],
            }}},
        }]
        if include_pod:
            objects.append({
                "kind": "Pod",
                "metadata": {
                    "uid": pod_uid, "name": "api-old", "namespace": "production",
                    "creationTimestamp": "2026-12-06T04:30:00Z",
                    "ownerReferences": [{
                        "uid": workload_uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {},
            })
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="runtime-gap"
        )

    previous = snapshot(include_pod=False)
    current = snapshot(include_pod=True)
    args = {
        "previous_captured_at": datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        "current_captured_at": datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    }
    correlation = next(
        item for item in correlate_kubernetes_workload_changes(
            previous, current, **args
        ) if item.workload_uid == workload_uid
    )
    assert correlation.pod_creation_timing == (
        f"{pod_uid}=created_at_or_before_previous_capture",
    )
    assert correlation.temporal_assessment == "newly_observed_pods_predate_previous_capture"

    with pytest.raises(ValueError, match="timezone-aware"):
        correlate_kubernetes_workload_changes(
            previous,
            current,
            previous_captured_at=datetime(2026, 12, 6, 5, 0),
            current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
        )


def test_kubernetes_runtime_correlation_joins_exact_audit_and_webhook_to_pod_timing() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import (
        correlate_kubernetes_audit_events,
        correlate_kubernetes_workload_changes,
        diff_kubernetes_workload_templates,
        parse_kubernetes_audit_events_json,
        parse_kubernetes_inventory_json,
    )

    workload_uid = "00000000-0000-0000-0000-000000000561"
    replica_uid = "00000000-0000-0000-0000-000000000562"
    pod_uid = "00000000-0000-0000-0000-000000000563"

    def snapshot(*, image: str, include_pod: bool):
        objects = [
            {
                "kind": "Deployment",
                "metadata": {
                    "uid": workload_uid, "name": "api", "namespace": "production",
                },
                "spec": {"template": {"spec": {
                    "serviceAccountName": "api-admin",
                    "containers": [{"name": "api", "image": image}],
                }}},
            },
            {
                "kind": "ReplicaSet",
                "metadata": {
                    "uid": replica_uid, "name": "api-rs", "namespace": "production",
                    "ownerReferences": [{
                        "uid": workload_uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {},
            },
        ]
        if include_pod:
            objects.append({
                "kind": "Pod",
                "metadata": {
                    "uid": pod_uid, "name": "api-new", "namespace": "production",
                    "creationTimestamp": "2026-12-06T05:40:00Z",
                    "ownerReferences": [{
                        "uid": replica_uid, "kind": "ReplicaSet", "name": "api-rs",
                        "controller": True,
                    }],
                },
                "spec": {"serviceAccountName": "api-admin"},
            })
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="audit-runtime-join"
        )

    previous = snapshot(image="example/api:1", include_pod=False)
    current = snapshot(image="example/api:2", include_pod=True)
    changes = diff_kubernetes_workload_templates(previous, current)
    audit_events = parse_kubernetes_audit_events_json(json.dumps([{
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "auditID": "audit-runtime-join-001",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z",
        "verb": "patch",
        "objectRef": {
            "apiGroup": "apps",
            "resource": "deployments",
            "namespace": "production",
            "name": "api",
            "uid": workload_uid,
        },
        "responseStatus": {"code": 200},
        "annotations": {
            "mutation.webhook.admission.k8s.io/round_0_index_0": json.dumps({
                "configuration": "security-mutators",
                "webhook": "inject-runtime-identity.example.test",
                "mutated": True,
            }),
        },
    }]))
    audit_correlations = correlate_kubernetes_audit_events(
        changes,
        audit_events,
        cluster_id="audit-runtime-join",
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    )
    runtime = correlate_kubernetes_workload_changes(
        previous,
        current,
        changes,
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
        audit_correlations=audit_correlations,
    )
    deployment = next(item for item in runtime if item.workload_uid == workload_uid)
    assert deployment.matching_audit_event_count == 1
    assert deployment.successful_uid_audit_event_ids == ("audit-runtime-join-001",)
    assert deployment.successful_uid_audit_webhook_observations == ((
        "audit-runtime-join-001",
        0,
        0,
        "security-mutators",
        "inject-runtime-identity.example.test",
        True,
    ),)
    assert deployment.pod_audit_sequence_assessments == (
        f"{pod_uid}=successful_uid_matched_audit_response_precedes_pod_creation",
    )
    assert deployment.causal_link_established is False


def test_kubernetes_runtime_correlation_rejects_untrusted_audit_sequence_evidence() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import (
        KubernetesAuditCorrelation,
        correlate_kubernetes_workload_changes,
        diff_kubernetes_workload_templates,
        parse_kubernetes_inventory_json,
    )

    workload_uid = "00000000-0000-0000-0000-000000000571"
    pod_uid = "00000000-0000-0000-0000-000000000572"
    previous = parse_kubernetes_inventory_json(json.dumps([{
        "kind": "Deployment",
        "metadata": {"uid": workload_uid, "name": "api", "namespace": "production"},
        "spec": {"template": {"spec": {
            "containers": [{"name": "api", "image": "example/api:1"}],
        }}},
    }]), cluster_id="audit-runtime-negative")
    current = parse_kubernetes_inventory_json(json.dumps([
        {
            "kind": "Deployment",
            "metadata": {"uid": workload_uid, "name": "api", "namespace": "production"},
            "spec": {"template": {"spec": {
                "containers": [{"name": "api", "image": "example/api:2"}],
            }}},
        },
        {
            "kind": "Pod",
            "metadata": {
                "uid": pod_uid, "name": "api-new", "namespace": "production",
                "creationTimestamp": "2026-12-06T05:40:00Z",
                "ownerReferences": [{
                    "uid": workload_uid, "kind": "Deployment", "name": "api",
                    "controller": True,
                }],
            },
            "spec": {},
        },
    ]), cluster_id="audit-runtime-negative")
    changes = diff_kubernetes_workload_templates(previous, current)
    untrusted = (
        KubernetesAuditCorrelation(
            cluster_id="audit-runtime-negative",
            workload_uid=workload_uid,
            workload_kind="Deployment",
            workload_name="api",
            namespace="production",
            change_kind="modified",
            audit_id="name-only",
            event_timestamp="2026-12-06T05:20:00+00:00",
            verb="patch",
            username="operator",
            response_code=200,
            identity_match="namespace_name_only",
            event_outcome="successful_api_response",
            temporal_match=True,
        ),
        KubernetesAuditCorrelation(
            cluster_id="audit-runtime-negative",
            workload_uid=workload_uid,
            workload_kind="Deployment",
            workload_name="api",
            namespace="production",
            change_kind="modified",
            audit_id="denied",
            event_timestamp="2026-12-06T05:25:00+00:00",
            verb="patch",
            username="operator",
            response_code=403,
            identity_match="uid",
            event_outcome="api_request_not_successful",
            temporal_match=True,
        ),
    )
    runtime = correlate_kubernetes_workload_changes(
        previous,
        current,
        changes,
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
        audit_correlations=untrusted,
    )
    deployment = next(item for item in runtime if item.workload_uid == workload_uid)
    assert deployment.matching_audit_event_count == 2
    assert deployment.successful_uid_audit_event_ids == ()
    assert deployment.successful_uid_audit_webhook_observations == ()
    assert deployment.pod_audit_sequence_assessments == (
        f"{pod_uid}=no_successful_uid_matched_audit_response",
    )


def test_kubernetes_audit_parser_minimizes_sensitive_request_response_data() -> None:
    from vre.input.kubernetes import parse_kubernetes_audit_events_json

    raw = json.dumps({
        "apiVersion": "audit.k8s.io/v1",
        "kind": "EventList",
        "items": [{
            "auditID": "audit-001",
            "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:30:00Z",
            "verb": "patch",
            "user": {"username": "system:serviceaccount:ops:deployer"},
            "objectRef": {
                "apiGroup": "apps",
                "apiVersion": "v1",
                "resource": "deployments",
                "namespace": "production",
                "name": "api",
                "uid": "00000000-0000-0000-0000-000000000501",
            },
            "responseStatus": {"code": 200},
            "requestObject": {"spec": {"template": {"spec": {
                "containers": [{"env": [{"name": "TOKEN", "value": "must-not-retain"}]}],
            }}}},
            "responseObject": {"data": {"password": "also-must-not-retain"}},
            "sourceIPs": ["192.0.2.10"],
            "requestURI": "/apis/apps/v1/namespaces/production/deployments/api",
        }],
    })
    events = parse_kubernetes_audit_events_json(raw)
    assert len(events) == 1
    event = events[0]
    assert event.audit_id == "audit-001"
    assert event.verb == "patch"
    assert event.username == "system:serviceaccount:ops:deployer"
    assert event.uid == "00000000-0000-0000-0000-000000000501"
    assert event.response_code == 200
    serialized = repr(event)
    assert "must-not-retain" not in serialized
    assert "also-must-not-retain" not in serialized
    assert "192.0.2.10" not in serialized
    assert "requestURI" not in serialized


def test_kubernetes_audit_correlation_matches_identity_time_and_api_outcome() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import (
        correlate_kubernetes_audit_events,
        diff_kubernetes_workload_templates,
        parse_kubernetes_audit_events_json,
    )

    uid = "00000000-0000-0000-0000-000000000511"
    before = parse_kubernetes_inventory_json(json.dumps([{
        "kind": "Deployment",
        "metadata": {"uid": uid, "name": "api", "namespace": "production"},
        "spec": {"template": {"spec": {
            "containers": [{"name": "api", "image": "example/api:1"}],
        }}},
    }]), cluster_id="audit-correlation")
    after = parse_kubernetes_inventory_json(json.dumps([{
        "kind": "Deployment",
        "metadata": {"uid": uid, "name": "api", "namespace": "production"},
        "spec": {"template": {"spec": {
            "containers": [{"name": "api", "image": "example/api:2"}],
        }}},
    }]), cluster_id="audit-correlation")
    changes = diff_kubernetes_workload_templates(before, after)
    audit = parse_kubernetes_audit_events_json(json.dumps([
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "in-window", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:30:00Z", "verb": "patch",
            "user": {"username": "operator"},
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "production", "name": "api", "uid": uid,
            },
            "responseStatus": {"code": 200},
        },
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "outside-window", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T04:30:00Z", "verb": "patch",
            "user": {"username": "operator"},
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "production", "name": "api", "uid": uid,
            },
            "responseStatus": {"code": 200},
        },
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "denied", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:40:00Z", "verb": "patch",
            "user": {"username": "operator"},
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "production", "name": "api", "uid": uid,
            },
            "responseStatus": {"code": 403},
        },
    ]))
    correlations = correlate_kubernetes_audit_events(
        changes, audit, cluster_id="audit-correlation",
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    )
    # Correlations are returned in deterministic timestamp order, not source-file order.
    assert [item.audit_id for item in correlations] == [
        "outside-window", "in-window", "denied"
    ]
    assert [item.temporal_match for item in correlations] == [False, True, True]
    assert [item.event_outcome for item in correlations] == [
        "successful_api_response", "successful_api_response",
        "api_request_not_successful",
    ]
    assert all(item.identity_match == "uid" for item in correlations)
    assert all(item.causal_link_established is False for item in correlations)


def test_kubernetes_audit_correlation_does_not_promote_name_only_or_uid_mismatch() -> None:
    from datetime import UTC, datetime

    from vre.input.kubernetes import (
        KubernetesWorkloadTemplateChange,
        correlate_kubernetes_audit_events,
        parse_kubernetes_audit_events_json,
    )

    uid = "00000000-0000-0000-0000-000000000521"
    change = KubernetesWorkloadTemplateChange(
        cluster_id="audit-identity",
        workload_uid=uid,
        workload_kind="Deployment",
        workload_name="api",
        namespace="production",
        change_kind="modified",
        previous_resource_version="1",
        current_resource_version="2",
        previous_fingerprint="a",
        current_fingerprint="b",
        changed_fields=("template_containers",),
    )
    audit = parse_kubernetes_audit_events_json(json.dumps([
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "name-only", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:30:00Z", "verb": "update",
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "production", "name": "api",
            },
            "responseStatus": {"code": 200},
        },
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "wrong-uid", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:31:00Z", "verb": "update",
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "production", "name": "api",
                "uid": "00000000-0000-0000-0000-000000000522",
            },
            "responseStatus": {"code": 200},
        },
    ]))
    correlations = correlate_kubernetes_audit_events(
        (change,), audit, cluster_id="audit-identity",
        previous_captured_at=datetime(2026, 12, 6, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 6, 6, 0, tzinfo=UTC),
    )
    assert [item.identity_match for item in correlations] == [
        "namespace_name_only", "uid_mismatch"
    ]
    assert all(item.causal_link_established is False for item in correlations)


def test_kubernetes_audit_parser_retains_only_mutation_webhook_metadata() -> None:
    from vre.input.kubernetes import parse_kubernetes_audit_events_json

    event = {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z",
        "verb": "patch",
        "objectRef": {"apiGroup": "apps", "resource": "deployments"},
        "annotations": {
            "mutation.webhook.admission.k8s.io/round_1_index_2": json.dumps({
                "configuration": "policy-mutator",
                "webhook": "mutate.example.test",
                "mutated": True,
            }),
            "mutation.webhook.admission.k8s.io/round_0_index_0": json.dumps({
                "configuration": "defaults",
                "webhook": "default.example.test",
                "mutated": False,
            }),
            "patch.webhook.admission.k8s.io/round_1_index_2": json.dumps({
                "configuration": "policy-mutator",
                "webhook": "mutate.example.test",
                "patch": [{"op": "add", "path": "/spec/token", "value": "do-not-retain"}],
                "patchType": "JSONPatch",
            }),
            "arbitrary.annotation": "sensitive-arbitrary-value",
        },
    }
    parsed = parse_kubernetes_audit_events_json(json.dumps(event))[0]
    assert [
        (item.round_index, item.order_index, item.configuration, item.webhook, item.mutated)
        for item in parsed.admission_webhooks
    ] == [
        (0, 0, "defaults", "default.example.test", False),
        (1, 2, "policy-mutator", "mutate.example.test", True),
    ]
    serialized = repr(parsed)
    assert "do-not-retain" not in serialized
    assert "sensitive-arbitrary-value" not in serialized
    assert "patch.webhook.admission.k8s.io" not in serialized


def test_kubernetes_audit_parser_rejects_malformed_mutation_webhook_metadata() -> None:
    from vre.input.kubernetes import parse_kubernetes_audit_events_json

    event = {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z",
        "verb": "patch",
        "objectRef": {"resource": "deployments"},
        "annotations": {
            "mutation.webhook.admission.k8s.io/round_0_index_0": json.dumps({
                "configuration": "mutator",
                "webhook": "mutate.example.test",
                "mutated": "true",
            }),
        },
    }
    with pytest.raises(ScanParseError, match="incomplete admission webhook metadata"):
        parse_kubernetes_audit_events_json(json.dumps(event))


def test_kubernetes_audit_parser_rejects_missing_timestamp_and_unsupported_version() -> None:
    from vre.input.kubernetes import parse_kubernetes_audit_events_json

    base = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1",
        "stage": "ResponseComplete", "verb": "patch",
        "objectRef": {"resource": "deployments"},
    }
    with pytest.raises(ScanParseError, match="missing stage, timestamp"):
        parse_kubernetes_audit_events_json(json.dumps(base))
    invalid = {**base, "apiVersion": "audit.k8s.io/v2",
               "stageTimestamp": "2026-12-06T05:30:00Z"}
    with pytest.raises(ScanParseError, match="audit.k8s.io/v1"):
        parse_kubernetes_audit_events_json(json.dumps(invalid))


def test_kubernetes_audit_parser_rejects_invalid_object_uid_and_event_kind() -> None:
    from vre.input.kubernetes import parse_kubernetes_audit_events_json

    event = {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z",
        "verb": "patch",
        "objectRef": {
            "resource": "deployments",
            "uid": "not-a-kubernetes-uid",
        },
    }
    with pytest.raises(ScanParseError, match="invalid objectRef.uid"):
        parse_kubernetes_audit_events_json(json.dumps(event))
    event["objectRef"] = {"resource": "deployments"}
    event["kind"] = "NotEvent"
    with pytest.raises(ScanParseError, match="audit.k8s.io/v1"):
        parse_kubernetes_audit_events_json(json.dumps(event))

def test_kubernetes_rbac_snapshot_delta_tracks_added_removed_and_modified_grants() -> None:
    role_uid = "00000000-0000-0000-0000-000000000801"
    binding_uid = "00000000-0000-0000-0000-000000000802"
    pod_uid = "00000000-0000-0000-0000-000000000803"

    def snapshot(
        *, include_exec: bool, expanded_read: bool = False, include_binding: bool = True
    ):
        rules = [{
            "apiGroups": [""],
            "resources": ["secrets"],
            "verbs": ["get", "list"] if expanded_read else ["get"],
        }]
        if include_exec:
            rules.append({
                "apiGroups": [""],
                "resources": ["pods/exec"],
                "verbs": ["create"],
            })
        objects = [{
            "kind": "Role",
            "metadata": {
                "uid": role_uid, "name": "operator", "namespace": "apps",
            },
            "rules": rules,
        }, {
            "kind": "Pod",
            "metadata": {
                "uid": pod_uid, "name": "web", "namespace": "apps",
            },
            "spec": {"containers": [{"name": "web", "image": "web:v1"}]},
        }]
        if include_binding:
            objects.append({
                "kind": "RoleBinding",
                "metadata": {
                    "uid": binding_uid, "name": "operator-binding", "namespace": "apps",
                },
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role", "name": "operator",
                },
                "subjects": [{"kind": "User", "name": "analyst"}],
            })
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="rbac-delta-cluster"
        )

    previous = snapshot(include_exec=False)
    current = snapshot(include_exec=True, expanded_read=True)
    delta = diff_kubernetes_rbac_analysis(previous, current)

    assert delta["grants"]["counts"] == {
        "added": 1, "removed": 0, "modified": 1, "unchanged": 0,
    }
    assert delta["privilege_paths"]["counts"]["added"] >= 1
    assert delta["confirmation_status"] == "not_confirmed"
    assert delta["findings_created"] is False
    assert delta["attack_graph_edges_created"] is False

    removed = diff_kubernetes_rbac_analysis(
        current, snapshot(include_exec=False, expanded_read=False)
    )
    assert removed["grants"]["counts"]["removed"] == 1
    assert removed["grants"]["counts"]["modified"] == 1

    with pytest.raises(ValueError, match="same cluster"):
        diff_kubernetes_rbac_analysis(
            previous,
            parse_kubernetes_inventory_json(
                json.dumps([{
                    "kind": "Namespace",
                    "metadata": {
                        "uid": "00000000-0000-0000-0000-000000000804",
                        "name": "apps",
                    },
                }]),
                cluster_id="different-cluster",
            ),
        )



def test_kubernetes_workload_service_account_analysis_joins_runtime_identity_and_rbac_delta(
) -> None:
    from vre.input.kubernetes_analysis import (
        correlate_kubernetes_workload_service_accounts,
        diff_kubernetes_rbac_analysis,
    )

    workload_uid = "00000000-0000-0000-0000-000000000901"
    pod_before_uid = "00000000-0000-0000-0000-000000000902"
    pod_after_uid = "00000000-0000-0000-0000-000000000903"
    role_uid = "00000000-0000-0000-0000-000000000904"
    binding_uid = "00000000-0000-0000-0000-000000000905"

    def snapshot(service_account: str, pod_uid: str):
        objects = [
            {
                "kind": "Deployment",
                "metadata": {
                    "uid": workload_uid, "name": "api", "namespace": "apps",
                },
                "spec": {"template": {"spec": {
                    "serviceAccountName": service_account,
                    "containers": [{"name": "api", "image": "example/api:v1"}],
                }}},
            },
            {
                "kind": "Pod",
                "metadata": {
                    "uid": pod_uid, "name": f"api-{service_account}", "namespace": "apps",
                    "ownerReferences": [{
                        "uid": workload_uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {
                    "serviceAccountName": service_account,
                    "containers": [{"name": "api", "image": "example/api:v1"}],
                },
            },
            {
                "kind": "ServiceAccount",
                "metadata": {"uid": "00000000-0000-0000-0000-000000000906",
                             "name": service_account, "namespace": "apps"},
            },
            {
                "kind": "Role",
                "metadata": {"uid": role_uid, "name": "reader", "namespace": "apps"},
                "rules": [{
                    "apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
                }],
            },
            {
                "kind": "RoleBinding",
                "metadata": {
                    "uid": binding_uid, "name": "reader-binding", "namespace": "apps",
                },
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role", "name": "reader",
                },
                "subjects": [{
                    "kind": "ServiceAccount", "name": service_account, "namespace": "apps",
                }],
            },
        ]
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="workload-sa-rbac"
        )

    previous = snapshot("old-runtime", pod_before_uid)
    current = snapshot("new-runtime", pod_after_uid)
    delta = diff_kubernetes_rbac_analysis(previous, current)
    result = correlate_kubernetes_workload_service_accounts(previous, current, delta)

    assert result["workload_count"] == 1
    workload = result["items"][0]
    assert workload["workload_uid"] == workload_uid
    assert workload["previous_template_service_account"] == "apps/old-runtime"
    assert workload["current_template_service_account"] == "apps/new-runtime"
    assert workload["template_service_account_changed"] is True
    assert workload["previous_runtime_pods"] == [{
        "pod_uid": pod_before_uid,
        "pod_name": "api-old-runtime",
        "service_account_name": "old-runtime",
        "service_account_ref": "apps/old-runtime",
    }]
    assert workload["current_runtime_pods"] == [{
        "pod_uid": pod_after_uid,
        "pod_name": "api-new-runtime",
        "service_account_name": "new-runtime",
        "service_account_ref": "apps/new-runtime",
    }]
    changes = {
        item["service_account_ref"]: item["grant_changes"]
        for item in workload["related_service_account_rbac_deltas"]
    }
    assert changes["apps/old-runtime"][0]["status"] == "removed"
    assert changes["apps/new-runtime"][0]["status"] == "added"
    assert result["confirmation_status"] == "not_confirmed"
    assert result["findings_created"] is False
    assert result["attack_graph_edges_created"] is False



def test_pod_controller_chain_handles_daemonsets_and_multiple_pods_without_false_owners():
    from vre.input.kubernetes import resolve_kubernetes_pod_controller_chains
    from vre.input.kubernetes_analysis import _workload_pod_descendants

    daemonset_uid = "00000000-0000-0000-0000-000000009101"
    unrelated_uid = "00000000-0000-0000-0000-000000009102"
    pod_uids = [
        "00000000-0000-0000-0000-000000009103",
        "00000000-0000-0000-0000-000000009104",
    ]
    objects = [{
        "kind": "DaemonSet",
        "metadata": {"uid": daemonset_uid, "name": "node-agent", "namespace": "system"},
        "spec": {"template": {"spec": {"containers": [{"name": "agent", "image": "agent:v1"}]}}},
    }, {
        "kind": "Deployment",
        "metadata": {"uid": unrelated_uid, "name": "observer", "namespace": "system"},
    }]
    for index, pod_uid in enumerate(pod_uids):
        objects.append({
            "kind": "Pod",
            "metadata": {
                "uid": pod_uid, "name": f"node-agent-{index}", "namespace": "system",
                "ownerReferences": [
                    {"uid": unrelated_uid, "kind": "Deployment", "name": "observer",
                     "controller": False},
                    {"uid": daemonset_uid, "kind": "DaemonSet", "name": "node-agent",
                     "controller": True},
                ],
            },
            "spec": {"containers": [{"name": "agent", "image": "agent:v1"}]},
        })
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="daemonset-chain")

    chains = resolve_kubernetes_pod_controller_chains(inventory)
    descendants = _workload_pod_descendants(inventory)

    assert [owner.kind for owner in chains[pod_uids[0]]] == ["DaemonSet"]
    assert [owner.uid for owner in chains[pod_uids[1]]] == [daemonset_uid]
    assert [pod.uid for pod in descendants[daemonset_uid]] == sorted(pod_uids)
    assert descendants[unrelated_uid] == []


def test_pod_controller_chain_stops_on_ambiguous_controller_references():
    from vre.input.kubernetes import resolve_kubernetes_pod_controller_chains

    objects = [
        {"kind": "DaemonSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009111",
            "name": "agent-a", "namespace": "system",
        }},
        {"kind": "DaemonSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009112",
            "name": "agent-b", "namespace": "system",
        }},
        {"kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009113",
            "name": "agent-pod", "namespace": "system",
            "ownerReferences": [
                {"uid": "00000000-0000-0000-0000-000000009111",
                 "kind": "DaemonSet", "name": "agent-a", "controller": True},
                {"uid": "00000000-0000-0000-0000-000000009112",
                 "kind": "DaemonSet", "name": "agent-b", "controller": True},
            ],
        }},
    ]
    inventory = parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="ambiguous-owner")

    assert resolve_kubernetes_pod_controller_chains(inventory)[
        "00000000-0000-0000-0000-000000009113"
    ] == ()


def test_kubernetes_controller_chain_uses_fallback_snapshot_for_omitted_ancestors() -> None:
    from vre.input.kubernetes import resolve_kubernetes_pod_controller_chains

    previous_objects = [
        {"kind": "Deployment", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009121",
            "name": "web", "namespace": "apps",
        }},
        {"kind": "ReplicaSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009122",
            "name": "web-rs", "namespace": "apps",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009121",
                "kind": "Deployment", "name": "web", "controller": True,
            }],
        }},
    ]
    current_objects = [{
        "kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009123",
            "name": "web-pod", "namespace": "apps",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009122",
                "kind": "ReplicaSet", "name": "web-rs", "controller": True,
            }],
        },
    }]
    previous = parse_kubernetes_inventory_json(
        json.dumps(previous_objects), cluster_id="fallback-chain"
    )
    current = parse_kubernetes_inventory_json(
        json.dumps(current_objects), cluster_id="fallback-chain"
    )

    chains = resolve_kubernetes_pod_controller_chains(current, previous)

    assert [item.kind for item in chains["00000000-0000-0000-0000-000000009123"]] == [
        "ReplicaSet", "Deployment",
    ]


def test_kubernetes_controller_ownership_analysis_explains_ambiguous_and_missing_links():
    from vre.input.kubernetes import analyze_kubernetes_controller_ownership

    objects = [
        {"kind": "DaemonSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009131",
            "name": "agent-a", "namespace": "system",
        }},
        {"kind": "DaemonSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009132",
            "name": "agent-b", "namespace": "system",
        }},
        {"kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009133",
            "name": "resolved", "namespace": "system",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009131",
                "kind": "DaemonSet", "name": "agent-a", "controller": True,
            }],
        }},
        {"kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009134",
            "name": "ambiguous", "namespace": "system",
            "ownerReferences": [
                {"uid": "00000000-0000-0000-0000-000000009131",
                 "kind": "DaemonSet", "name": "agent-a", "controller": True},
                {"uid": "00000000-0000-0000-0000-000000009132",
                 "kind": "DaemonSet", "name": "agent-b", "controller": True},
            ],
        }},
        {"kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009135",
            "name": "missing", "namespace": "system",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009136",
                "kind": "DaemonSet", "name": "missing", "controller": True,
            }],
        }},
        {"kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009137",
            "name": "informational", "namespace": "system",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009131",
                "kind": "DaemonSet", "name": "agent-a", "controller": False,
            }],
        }},
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="ownership-analysis"
    )

    result = analyze_kubernetes_controller_ownership(inventory)

    assert result["resolved_controller_count"] == 1
    assert result["ambiguous_controller_count"] == 1
    assert result["unresolved_controller_count"] == 2
    assert result["non_controller_only_count"] == 1
    statuses = {item["child_name"]: item["status"] for item in result["items"]}
    assert statuses == {
        "resolved": "resolved",
        "ambiguous": "ambiguous_controller_references",
        "missing": "owner_not_found",
        "informational": "non_controller_references_only",
    }


def test_workload_pod_descendants_resolves_controller_chain_across_snapshot_gaps():
    from vre.input.kubernetes_analysis import _workload_pod_descendants

    previous_objects = [
        {"kind": "Deployment", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009141",
            "name": "web", "namespace": "apps",
        }},
        {"kind": "ReplicaSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009142",
            "name": "web-rs", "namespace": "apps",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009141",
                "kind": "Deployment", "name": "web", "controller": True,
            }],
        }},
    ]
    current_objects = [{
        "kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009143",
            "name": "web-pod", "namespace": "apps",
            "ownerReferences": [{
                "uid": "00000000-0000-0000-0000-000000009142",
                "kind": "ReplicaSet", "name": "web-rs", "controller": True,
            }],
        },
        "spec": {"containers": [{"name": "web", "image": "web:v1"}]},
    }]
    previous = parse_kubernetes_inventory_json(
        json.dumps(previous_objects), cluster_id="snapshot-gap"
    )
    current = parse_kubernetes_inventory_json(
        json.dumps(current_objects), cluster_id="snapshot-gap"
    )

    descendants = _workload_pod_descendants(current, previous)

    assert [pod.uid for pod in descendants["00000000-0000-0000-0000-000000009141"]] == [
        "00000000-0000-0000-0000-000000009143"
    ]


def test_kubernetes_rbac_pod_attribution_uses_only_unique_controller_owner_chains():
    from vre.input.kubernetes_rbac import (
        analyze_kubernetes_privilege_paths,
        analyze_kubernetes_rbac,
    )

    daemonset_uid = "00000000-0000-0000-0000-000000009151"
    second_daemonset_uid = "00000000-0000-0000-0000-000000009152"
    pod_uids = {
        "valid": "00000000-0000-0000-0000-000000009153",
        "non_controller": "00000000-0000-0000-0000-000000009154",
        "ambiguous": "00000000-0000-0000-0000-000000009155",
    }
    objects = [
        {"kind": "DaemonSet", "metadata": {
            "uid": daemonset_uid, "name": "agent-a", "namespace": "system",
        }},
        {"kind": "DaemonSet", "metadata": {
            "uid": second_daemonset_uid, "name": "agent-b", "namespace": "system",
        }},
        {"kind": "ClusterRole", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009156",
            "name": "daemonset-operator",
        }, "rules": [{
            "apiGroups": ["apps"],
            "resources": ["daemonsets"],
            "resourceNames": ["agent-a"],
            "verbs": ["patch"],
        }]},
        {"kind": "ClusterRoleBinding", "metadata": {
            "uid": "00000000-0000-0000-0000-000000009157",
            "name": "daemonset-operator-binding",
        }, "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "daemonset-operator",
        }, "subjects": [{"kind": "User", "name": "operator"}]},
    ]
    for name, pod_uid in pod_uids.items():
        references = [{
            "uid": daemonset_uid, "kind": "DaemonSet",
            "name": "agent-a", "controller": name != "non_controller",
        }]
        if name == "ambiguous":
            references.append({
                "uid": second_daemonset_uid, "kind": "DaemonSet",
                "name": "agent-b", "controller": True,
            })
        objects.append({
            "kind": "Pod",
            "metadata": {
                "uid": pod_uid, "name": f"agent-a-{name}", "namespace": "system",
                "ownerReferences": references,
            },
            "spec": {"containers": [{"name": "agent", "image": "agent:v1"}]},
        })
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="rbac-controller-attribution"
    )

    paths = analyze_kubernetes_privilege_paths(
        inventory, analyze_kubernetes_rbac(inventory)
    )
    target_path = next(
        item for item in paths
        if item.path_kind == "workload_pod_template_control"
        and item.target_kind == "DaemonSet"
        and item.target_name == "agent-a"
    )

    assert target_path.observed_pod_uids == (pod_uids["valid"],)


def test_kubernetes_assessment_plans_workload_service_account_rbac_delta_end_to_end():
    from datetime import UTC, datetime

    from vre.input.kubernetes import parse_kubernetes_audit_events_json
    from vre.input.kubernetes_analysis import analyze_kubernetes_assessment

    deployment_uid = "00000000-0000-0000-0000-000000009201"
    pod_uid = "00000000-0000-0000-0000-000000009202"
    role_uid = "00000000-0000-0000-0000-000000009203"
    binding_uid = "00000000-0000-0000-0000-000000009204"

    def snapshot(service_account: str, image: str, *, include_pod: bool):
        objects = [
            {
                "kind": "Deployment",
                "metadata": {
                    "uid": deployment_uid, "name": "api", "namespace": "apps",
                },
                "spec": {"template": {"spec": {
                    "serviceAccountName": service_account,
                    "containers": [{"name": "api", "image": image}],
                }}},
            },
            {
                "kind": "ServiceAccount",
                "metadata": {
                    "uid": "00000000-0000-0000-0000-000000009205",
                    "name": service_account, "namespace": "apps",
                },
            },
            {
                "kind": "Role",
                "metadata": {"uid": role_uid, "name": "reader", "namespace": "apps"},
                "rules": [{
                    "apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
                }],
            },
            {
                "kind": "RoleBinding",
                "metadata": {
                    "uid": binding_uid, "name": "reader-binding", "namespace": "apps",
                },
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role", "name": "reader",
                },
                "subjects": [{
                    "kind": "ServiceAccount", "name": service_account, "namespace": "apps",
                }],
            },
        ]
        if include_pod:
            objects.append({
                "kind": "Pod",
                "metadata": {
                    "uid": pod_uid, "name": "api-new", "namespace": "apps",
                    "ownerReferences": [{
                        "uid": deployment_uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {
                    "serviceAccountName": service_account,
                    "containers": [{"name": "api", "image": image}],
                },
            })
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="sa-audit-integration"
        )

    previous = snapshot("old-runtime", "api:v1", include_pod=False)
    current = snapshot("new-runtime", "api:v2", include_pod=True)
    audit = parse_kubernetes_audit_events_json(json.dumps([
        {
            "kind": "Event", "apiVersion": "audit.k8s.io/v1",
            "auditID": "deployment-update", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-14T05:30:00Z", "verb": "patch",
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "apps", "name": "api", "uid": deployment_uid,
            },
            "responseStatus": {"code": 200},
        },
        {
            "kind": "Event", "apiVersion": "audit.k8s.io/v1",
            "auditID": "pod-create", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-14T05:30:01Z", "verb": "create",
            "objectRef": {
                "resource": "pods", "namespace": "apps",
                "name": "api-new", "uid": pod_uid,
            },
            "responseStatus": {"code": 201},
        },
    ]))

    result = analyze_kubernetes_assessment(
        previous,
        current,
        audit,
        previous_captured_at=datetime(2026, 12, 14, 5, 0, tzinfo=UTC),
        current_captured_at=datetime(2026, 12, 14, 6, 0, tzinfo=UTC),
    )

    planner = result["planner_analysis"]
    gap = next(
        item for item in planner["evidence_gaps"]
        if item["gap_type"] == "kubernetes_workload_service_account_rbac_change"
    )
    assert gap["actor"] == "apps/new-runtime"
    assert gap["target"] == "Deployment:api"
    assert gap["evidence_refs"]["binding_uids"] == [binding_uid]
    assert planner["service_account_gap_count"] == 1
    assert "kubernetes_workload_service_account_rbac" in (
        planner["coverage"]["assessed_domains"]
    )
    assert result["controller_analysis"]["chains"][0]["sequence_assessment"] == (
        "exact_uid_audit_sequence_temporally_compatible"
    )
    assert result["findings_created"] is False
    assert result["attack_graph_edges_created"] is False
