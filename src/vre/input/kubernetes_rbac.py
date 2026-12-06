"""Deterministic, evidence-preserving Kubernetes RBAC permission analysis."""

from __future__ import annotations

from dataclasses import dataclass

from vre.input.kubernetes import KubernetesInventory


@dataclass(frozen=True)
class KubernetesRBACGrant:
    cluster_id: str
    binding_uid: str
    binding_kind: str
    subject_kind: str
    subject_name: str
    subject_namespace: str | None
    role_kind: str
    role_name: str
    role_namespace: str | None
    rule_index: int
    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    resource_names: tuple[str, ...]
    verbs: tuple[str, ...]
    non_resource_urls: tuple[str, ...]
    binding_namespace: str | None
    risk_indicators: tuple[str, ...]

    @property
    def cluster_scoped(self) -> bool:
        return self.binding_kind == "ClusterRoleBinding" or self.role_kind == "ClusterRole"


def _matches(values: tuple[str, ...], requested: str) -> bool:
    return "*" in values or requested in values


def grant_allows_resource(
    grant: KubernetesRBACGrant,
    *,
    verb: str,
    api_group: str,
    resource: str,
    namespace: str | None,
    resource_name: str | None = None,
) -> bool:
    """Evaluate one normalized grant for a concrete Kubernetes resource request."""
    if not _matches(grant.verbs, verb):
        return False
    if not _matches(grant.api_groups, api_group):
        return False
    if not _matches(grant.resources, resource):
        return False
    if grant.resource_names and (
        resource_name is None or not _matches(grant.resource_names, resource_name)
    ):
        return False
    if grant.cluster_scoped:
        return True
    return namespace is not None and namespace == grant.binding_namespace


def grant_allows_non_resource_url(
    grant: KubernetesRBACGrant, *, verb: str, url: str
) -> bool:
    """Evaluate non-resource URL grants with Kubernetes-style terminal wildcard."""
    if not _matches(grant.verbs, verb):
        return False
    for pattern in grant.non_resource_urls:
        if pattern == "*" or pattern == url:
            return True
        if pattern.endswith("*") and url.startswith(pattern[:-1]):
            return True
    return False


def _risk_indicators(
    *,
    api_groups: tuple[str, ...],
    resources: tuple[str, ...],
    verbs: tuple[str, ...],
) -> tuple[str, ...]:
    risks: list[str] = []
    wildcard = "*" in api_groups or "*" in resources or "*" in verbs
    if wildcard:
        risks.append("wildcard_authorization")
    if _matches(resources, "secrets") and _matches(verbs, "get"):
        risks.append("read_secrets")
    if _matches(resources, "pods/exec") and _matches(verbs, "create"):
        risks.append("pod_exec")
    if _matches(resources, "pods") and _matches(verbs, "create"):
        risks.append("create_pods")
    if _matches(resources, "roles") or _matches(resources, "clusterroles"):
        if _matches(verbs, "bind") or _matches(verbs, "escalate") or _matches(verbs, "create") or _matches(verbs, "update") or _matches(verbs, "patch"):
            risks.append("rbac_mutation")
    if _matches(resources, "rolebindings") or _matches(resources, "clusterrolebindings"):
        if any(_matches(verbs, item) for item in ("create", "update", "patch", "delete")):
            risks.append("rbac_binding_mutation")
    if _matches(resources, "serviceaccounts/token") and _matches(verbs, "create"):
        risks.append("service_account_token_creation")
    if _matches(resources, "users") or _matches(resources, "groups") or _matches(resources, "serviceaccounts"):
        if _matches(verbs, "impersonate"):
            risks.append("impersonation")
    return tuple(dict.fromkeys(risks))


def analyze_kubernetes_rbac(inventory: KubernetesInventory) -> list[KubernetesRBACGrant]:
    """Resolve explicit bindings to role rules; do not infer token possession or reachability."""
    objects = {(item.kind, item.name, item.namespace): item for item in inventory.objects}
    grants: list[KubernetesRBACGrant] = []
    for binding in inventory.objects:
        if binding.kind not in {"RoleBinding", "ClusterRoleBinding"}:
            continue
        role_ref = binding.role_ref
        role_kind = role_ref.get("kind")
        role_name = role_ref.get("name")
        if role_kind not in {"Role", "ClusterRole"} or not role_name:
            continue
        role_namespace = None if role_kind == "ClusterRole" else binding.namespace
        role = objects.get((role_kind, role_name, role_namespace))
        if role is None:
            continue
        for subject in binding.rbac_subjects:
            for index, rule in enumerate(role.rbac_rules):
                api_groups = tuple(rule.get("apiGroups", []))
                resources = tuple(rule.get("resources", []))
                resource_names = tuple(rule.get("resourceNames", []))
                verbs = tuple(rule.get("verbs", []))
                urls = tuple(rule.get("nonResourceURLs", []))
                grants.append(KubernetesRBACGrant(
                    cluster_id=inventory.cluster_id,
                    binding_uid=binding.uid,
                    binding_kind=binding.kind,
                    subject_kind=subject["kind"],
                    subject_name=subject["name"],
                    subject_namespace=subject.get("namespace"),
                    role_kind=role_kind,
                    role_name=role_name,
                    role_namespace=role_namespace,
                    rule_index=index,
                    api_groups=api_groups,
                    resources=resources,
                    resource_names=resource_names,
                    verbs=verbs,
                    non_resource_urls=urls,
                    binding_namespace=binding.namespace,
                    risk_indicators=_risk_indicators(
                        api_groups=api_groups, resources=resources, verbs=verbs
                    ),
                ))
    return grants
