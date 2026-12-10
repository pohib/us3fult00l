"""Deterministic, evidence-preserving Kubernetes RBAC and privilege-path analysis."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace

from vre.input.kubernetes import KubernetesInventory, KubernetesInventoryItem

_MAX_RBAC_GRANTS = 100_000
_MAX_PRIVILEGE_PATHS = 50_000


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
    role_uid: str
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
        return self.binding_kind == "ClusterRoleBinding"

    @property
    def actor_namespace(self) -> str | None:
        if self.subject_kind != "ServiceAccount":
            return self.subject_namespace
        return self.subject_namespace or (
            self.binding_namespace if self.binding_kind == "RoleBinding" else None
        )

@dataclass(frozen=True)
class KubernetesPrivilegePath:
    """A candidate capability path, never a claim of successful exploitation."""
    cluster_id: str
    path_kind: str
    status: str
    actor_kind: str
    actor_name: str
    actor_namespace: str | None
    target_kind: str | None
    target_name: str | None
    target_namespace: str | None
    binding_uid: str
    role_uid: str
    rule_index: int
    required_permissions: tuple[str, ...]
    conditions: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    action_binding_uid: str | None = None
    action_role_uid: str | None = None
    action_rule_index: int | None = None
    action_api_group: str | None = None
    action_resource: str | None = None
    action_verb: str | None = None
    action_namespace: str | None = None
    action_resource_name: str | None = None
    configured_service_account_name: str | None = None
    configured_automount_service_account_token: bool | None = None
    observed_pod_uids: tuple[str, ...] = ()
    observed_pod_service_account_refs: tuple[str, ...] = ()
    observed_pod_token_mount_states: tuple[str, ...] = ()

def _matches(values: tuple[str, ...], requested: str) -> bool:
    return "*" in values or requested in values


def _has_api_group(values: tuple[str, ...], requested: str) -> bool:
    return _matches(values, requested)

def grant_allows_resource(grant: KubernetesRBACGrant, *, verb: str, api_group: str,
                          resource: str, namespace: str | None,
                          resource_name: str | None = None) -> bool:
    """Evaluate one normalized grant for a concrete Kubernetes resource request."""
    if not _matches(grant.verbs, verb) or not _matches(grant.api_groups, api_group):
        return False
    if not _matches(grant.resources, resource):
        return False
    # Kubernetes cannot enforce resourceNames for collection creation or
    # deletecollection. Named subresource requests (for example TokenRequest
    # and pods/exec) carry the parent resource name in the request URL.
    name_is_addressable = verb != "create" or "/" in resource
    if verb == "deletecollection":
        name_is_addressable = False
    if grant.resource_names and name_is_addressable and (
        resource_name is None or resource_name not in grant.resource_names
    ):
        return False
    if grant.cluster_scoped:
        return True
    return namespace is not None and namespace == grant.binding_namespace

def grant_allows_non_resource_url(grant: KubernetesRBACGrant, *, verb: str, url: str) -> bool:
    """Evaluate non-resource URL grants with Kubernetes-style terminal wildcard."""
    if not _matches(grant.verbs, verb):
        return False
    return any(pattern == "*" or pattern == url or
               (pattern.endswith("*") and url.startswith(pattern[:-1]))
               for pattern in grant.non_resource_urls)

def _risk_indicators(*, api_groups: tuple[str, ...], resources: tuple[str, ...],
                     verbs: tuple[str, ...]) -> tuple[str, ...]:
    risks: list[str] = []
    if "*" in api_groups or "*" in resources or "*" in verbs:
        risks.append("wildcard_authorization")
    core_api = _has_api_group(api_groups, "")
    rbac_api = _has_api_group(api_groups, "rbac.authorization.k8s.io")
    if core_api and _matches(resources, "secrets") and any(
        _matches(verbs, verb) for verb in ("get", "list", "watch")
    ):
        risks.append("read_secrets")
    if core_api and _matches(resources, "pods/exec") and _matches(verbs, "create"):
        risks.append("pod_exec")
    if core_api and _matches(resources, "nodes/proxy") and _matches(verbs, "get"):
        risks.append("kubelet_api_proxy_access")
    if core_api and _matches(resources, "pods/ephemeralcontainers") and any(
        _matches(verbs, verb) for verb in ("update", "patch")
    ):
        risks.append("pod_ephemeral_container_injection")
    if core_api and _matches(resources, "pods") and _matches(verbs, "create"):
        risks.append("create_pods")
    workload_resources = {
        ("apps", "deployments"), ("apps", "statefulsets"),
        ("apps", "daemonsets"), ("apps", "replicasets"),
        ("batch", "jobs"), ("batch", "cronjobs"),
    }
    if any(_has_api_group(api_groups, group) and _matches(resources, resource)
           for group, resource in workload_resources) and any(
        _matches(verbs, verb) for verb in ("create", "update", "patch")
    ):
        risks.append("workload_template_mutation")
    if core_api and _matches(resources, "serviceaccounts/token") and _matches(verbs, "create"):
        risks.append("service_account_token_creation")
    if rbac_api and (
        _matches(resources, "roles") or _matches(resources, "clusterroles")
    ) and any(
        _matches(verbs, verb) for verb in ("bind", "escalate", "create", "update", "patch")
    ):
        risks.append("rbac_mutation")
    if rbac_api and (
        _matches(resources, "rolebindings") or _matches(resources, "clusterrolebindings")
    ) and any(
        _matches(verbs, verb) for verb in ("create", "update", "patch")
    ):
        risks.append("rbac_binding_mutation")
    if core_api and any(
        _matches(resources, resource) for resource in ("users", "groups", "serviceaccounts")
    ) and _matches(verbs, "impersonate"):
        risks.append("impersonation")
    authentication_api = _has_api_group(api_groups, "authentication.k8s.io")
    if authentication_api and any(
        _matches(resources, resource) and _matches(verbs, verb)
        for resource, verb in (
            ("users", "impersonate:user-info"),
            ("groups", "impersonate:user-info"),
            ("serviceaccounts", "impersonate:serviceaccount"),
            ("nodes", "impersonate:arbitrary-node"),
            ("nodes", "impersonate:associated-node"),
        )
    ):
        risks.append("impersonation")
    if any(verb.startswith("impersonate-on:") for verb in verbs):
        risks.append("constrained_impersonation_action")
    return tuple(dict.fromkeys(risks))

def analyze_kubernetes_rbac(inventory: KubernetesInventory) -> list[KubernetesRBACGrant]:
    """Resolve explicit bindings to role rules; do not infer token possession or reachability."""
    objects = {(item.kind, item.name, item.namespace): item for item in inventory.objects}
    grants: list[KubernetesRBACGrant] = []
    for binding in inventory.objects:
        if binding.kind not in {"RoleBinding", "ClusterRoleBinding"}:
            continue
        role_kind, role_name = binding.role_ref.get("kind"), binding.role_ref.get("name")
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
                if len(grants) >= _MAX_RBAC_GRANTS:
                    raise ValueError(
                        "Kubernetes RBAC analysis exceeded 100,000 grants; "
                        "split the inventory into smaller snapshots."
                    )
                grants.append(KubernetesRBACGrant(
                    cluster_id=inventory.cluster_id, binding_uid=binding.uid,
                    binding_kind=binding.kind, subject_kind=subject["kind"],
                    subject_name=subject["name"], subject_namespace=subject.get("namespace"),
                    role_kind=role_kind, role_name=role_name, role_uid=role.uid,
                    role_namespace=role_namespace, rule_index=index,
                    api_groups=api_groups, resources=resources, resource_names=resource_names,
                    verbs=verbs, non_resource_urls=tuple(rule.get("nonResourceURLs", [])),
                    binding_namespace=binding.namespace,
                    risk_indicators=_risk_indicators(
                        api_groups=api_groups, resources=resources, verbs=verbs),
                ))
    return grants

def _pod_token_state(
    pod: KubernetesInventoryItem,
    service_accounts: dict[tuple[str, str], KubernetesInventoryItem],
) -> tuple[str, tuple[str, ...]]:
    name = pod.spec.get("serviceAccountName") or "default"
    account = service_accounts.get((pod.namespace or "", str(name)))
    pod_override = pod.spec.get("automountServiceAccountToken")
    if pod_override is False:
        return "disabled", ()
    if pod_override is True:
        return "enabled", ()
    account_setting = account.spec.get("automountServiceAccountToken") if account else None
    if account_setting is False:
        return "disabled", ()
    if account_setting is True:
        return "enabled", ()
    missing = ("effective ServiceAccount token-mount configuration",)
    if account is None:
        missing += ("referenced ServiceAccount object",)
    return "unknown_default_enabled", missing

def analyze_kubernetes_privilege_paths(
    inventory: KubernetesInventory, grants: list[KubernetesRBACGrant] | None = None,
) -> list[KubernetesPrivilegePath]:
    """Build bounded, evidence-linked candidate paths from explicit RBAC and inventory."""
    resolved = grants if grants is not None else analyze_kubernetes_rbac(inventory)
    objects = list(inventory.objects)
    accounts = {(item.namespace or "", item.name): item for item in objects
                if item.kind == "ServiceAccount"}
    pods = [item for item in objects if item.kind == "Pod"]
    objects_by_uid = {item.uid: item for item in objects}
    pods_by_owner_uid: dict[str, dict[str, KubernetesInventoryItem]] = {}
    for pod in pods:
        frontier = [pod]
        visited = {pod.uid}
        for _ in range(16):
            next_frontier: list[KubernetesInventoryItem] = []
            for current in frontier:
                for reference in current.owner_references:
                    owner = objects_by_uid.get(reference.get("uid", ""))
                    if owner is None or owner.uid in visited:
                        continue
                    visited.add(owner.uid)
                    pods_by_owner_uid.setdefault(owner.uid, {})[pod.uid] = pod
                    next_frontier.append(owner)
            if not next_frontier:
                break
            frontier = next_frontier
    paths: list[KubernetesPrivilegePath] = []
    for grant in resolved:
        actor = dict(cluster_id=grant.cluster_id, status="potential",
                     actor_kind=grant.subject_kind, actor_name=grant.subject_name,
                     actor_namespace=grant.actor_namespace, binding_uid=grant.binding_uid,
                     role_uid=grant.role_uid, rule_index=grant.rule_index)

        def add(kind: str, target_kind: str | None, target_name: str | None,
                target_ns: str | None, permissions: tuple[str, ...],
                conditions: tuple[str, ...], missing: tuple[str, ...] = (),
                actor_data: dict[str, object] = actor,
                configured_service_account_name: str | None = None,
                configured_automount_service_account_token: bool | None = None,
                observed_pod_uids: tuple[str, ...] = (),
                observed_pod_service_account_refs: tuple[str, ...] = (),
                observed_pod_token_mount_states: tuple[str, ...] = ()) -> None:
            if len(paths) >= _MAX_PRIVILEGE_PATHS:
                raise ValueError(
                    "Kubernetes privilege-path analysis exceeded 50,000 candidates; "
                    "split the inventory into smaller snapshots."
                )
            paths.append(KubernetesPrivilegePath(
                **actor_data, path_kind=kind, target_kind=target_kind, target_name=target_name,
                target_namespace=target_ns, required_permissions=permissions,
                conditions=conditions, missing_evidence=missing,
                configured_service_account_name=configured_service_account_name,
                configured_automount_service_account_token=(
                    configured_automount_service_account_token
                ),
                observed_pod_uids=observed_pod_uids,
                observed_pod_service_account_refs=observed_pod_service_account_refs,
                observed_pod_token_mount_states=observed_pod_token_mount_states))

        if "create_pods" in grant.risk_indicators:
            candidates = [sa for sa in accounts.values() if grant_allows_resource(
                grant, verb="create", api_group="", resource="pods", namespace=sa.namespace)]
            if not candidates:
                add("pod_creation_with_service_account", "ServiceAccount", None,
                    grant.binding_namespace, ("create pods (core API group)",),
                    ("A target ServiceAccount must exist in the granted namespace.",
                     "Admission policy, quota, scheduling, image availability and "
                     "workload controls may block creation."),
                    ("target ServiceAccount inventory",))
            for account in candidates:
                add("pod_creation_with_service_account", "ServiceAccount", account.name,
                    account.namespace, ("create pods (core API group)",),
                    ("Pod creation can select this existing namespace-local ServiceAccount.",
                     "Admission policy, quota, scheduling, image availability and "
                     "workload controls are unverified."),
                    ("admission policy decision", "quota and scheduling feasibility",
                     "runtime Pod creation and resulting identity"))

        if "workload_template_mutation" in grant.risk_indicators:
            workload_resources = (
                ("apps", "deployments", "Deployment"),
                ("apps", "statefulsets", "StatefulSet"),
                ("apps", "daemonsets", "DaemonSet"),
                ("apps", "replicasets", "ReplicaSet"),
                ("batch", "jobs", "Job"),
                ("batch", "cronjobs", "CronJob"),
            )
            for api_group, resource, target_kind in workload_resources:
                if not _matches(grant.api_groups, api_group) or not _matches(
                    grant.resources, resource
                ):
                    continue
                if grant.cluster_scoped:
                    target_namespace = None
                else:
                    target_namespace = grant.binding_namespace
                create_allowed = grant_allows_resource(
                    grant, verb="create", api_group=api_group, resource=resource,
                    namespace=target_namespace,
                )
                # A collection create cannot be constrained by resourceNames.
                if create_allowed:
                    add(
                        "workload_pod_template_control", target_kind, None,
                        target_namespace,
                        (f"create {resource} ({api_group} API group)",),
                        ("A newly created workload may define its Pod template and "
                         "select a namespace-local ServiceAccount.",
                         "Admission policy, quota, scheduling, image availability and "
                         "controller reconciliation are not established by RBAC inventory."),
                        ("chosen Pod template and ServiceAccount",
                         "admission decision and resulting workload/Pod",
                         "resulting Pod identity and runtime access",
                         "runtime identity and effective permissions"),
                    )
                for target_name in grant.resource_names or (None,):
                    allowed_verbs = tuple(
                        verb for verb in ("update", "patch")
                        if grant_allows_resource(
                            grant, verb=verb, api_group=api_group, resource=resource,
                            namespace=target_namespace, resource_name=target_name,
                        )
                    )
                    if not allowed_verbs:
                        continue
                    targets = [
                        item for item in objects
                        if item.kind == target_kind
                        and (target_namespace is None or item.namespace == target_namespace)
                        and (target_name is None or item.name == target_name)
                    ]
                    if not targets:
                        add(
                            "workload_pod_template_control", target_kind, target_name,
                            target_namespace,
                            tuple(f"{verb} {resource} ({api_group} API group)"
                                  for verb in allowed_verbs),
                            ("Updating a workload Pod template may change the identity "
                             "and execution context of subsequently created Pods.",
                             "Controller reconciliation and admission may prevent or "
                             "delay the change."),
                            ("target workload and current Pod template",
                             "accepted mutation and controller reconciliation",
                             "resulting Pod identity and runtime access"),
                        )
                    for target in targets:
                        # Only explicit ownerReferences connect existing Pods to a workload.
                        related_pods = list(
                            pods_by_owner_uid.get(target.uid, {}).values()
                        )
                        configured_sa = target.spec.get("template_service_account_name")
                        observed_sa_refs = tuple(sorted({
                            f"{pod.namespace}/{pod.spec['serviceAccountName']}"
                            for pod in related_pods
                            if pod.namespace
                            and isinstance(pod.spec.get("serviceAccountName"), str)
                            and pod.spec.get("serviceAccountName")
                        }))
                        related_uids = tuple(sorted(pod.uid for pod in related_pods))
                        observed_token_states = tuple(sorted(
                            f"{pod.uid}={_pod_token_state(pod, accounts)[0]}"
                            for pod in related_pods
                        ))
                        configured_automount = target.spec.get(
                            "template_automount_service_account_token"
                        )
                        add(
                            "workload_pod_template_control", target_kind, target.name,
                            target.namespace,
                            tuple(f"{verb} {resource} ({api_group} API group)"
                                  for verb in allowed_verbs),
                            ("The imported workload is a candidate target; the analyzer "
                             "does not infer write acceptance or controller reconciliation.",
                             "Pod-template changes can affect future Pods, not necessarily "
                             "already-running Pods.",
                             "Correlated Pods are linked only through explicit ownerReferences; "
                             "their observed ServiceAccount may differ from the desired template "
                             "and does not prove the effect of a proposed mutation."),
                            ("current Pod template and ServiceAccount",
                             "accepted mutation and controller reconciliation",
                             "resulting Pod identity and runtime access"),
                            configured_service_account_name=(
                                configured_sa if isinstance(configured_sa, str) else None
                            ),
                            configured_automount_service_account_token=(
                                configured_automount
                                if isinstance(configured_automount, bool) else None
                            ),
                            observed_pod_uids=related_uids,
                            observed_pod_service_account_refs=observed_sa_refs,
                            observed_pod_token_mount_states=observed_token_states,
                        )

        if "service_account_token_creation" in grant.risk_indicators:
            targets = [sa for sa in accounts.values() if grant_allows_resource(
                grant, verb="create", api_group="", resource="serviceaccounts/token",
                namespace=sa.namespace, resource_name=sa.name)]
            if not targets:
                for target_name in grant.resource_names or (None,):
                    add("service_account_token_request", "ServiceAccount", target_name,
                        grant.binding_namespace,
                        ("create serviceaccounts/token (core API group)",),
                        ("TokenRequest is namespaced; resourceNames, when present, are exact.",),
                        ("target ServiceAccount object and namespace",))
            for account in targets:
                add("service_account_token_request", "ServiceAccount", account.name,
                    account.namespace, ("create serviceaccounts/token (core API group)",),
                    ("A TokenRequest may issue an audience/expiration-scoped token.",
                     "Token issuance, audience, expiration, authentication and token use "
                     "are not verified."),
                    ("TokenRequest response", "token audience and expiration",
                     "successful authentication with the issued token"))

        if "kubelet_api_proxy_access" in grant.risk_indicators:
            for target_name in grant.resource_names or (None,):
                if grant_allows_resource(
                    grant, verb="get", api_group="", resource="nodes/proxy",
                    namespace=None, resource_name=target_name,
                ):
                    add(
                        "kubelet_api_proxy_access", "Node", target_name, None,
                        ("get nodes/proxy (core API group)",),
                        (
                            "Kubernetes documents that get on nodes/proxy is not "
                            "read-only and can authorize kubelet endpoints capable of "
                            "executing commands in containers on the node.",
                            "Fine-grained kubelet authorization may authorize selected "
                            "endpoints separately before falling back to nodes/proxy.",
                            "The imported RBAC snapshot does not establish kubelet "
                            "authentication/authorization configuration, endpoint "
                            "reachability, or a successful request.",
                        ),
                        (
                            "Node identity and current workloads on the node",
                            "kubelet authentication and authorization configuration",
                            "KubeletFineGrainedAuthz behavior and endpoint-specific "
                            "authorization result",
                            "reachable kubelet endpoint and observed operation",
                        ),
                    )

        if "pod_exec" in grant.risk_indicators:
            targets = [pod for pod in pods if grant_allows_resource(
                grant, verb="create", api_group="", resource="pods/exec",
                namespace=pod.namespace, resource_name=pod.name)]
            if not targets:
                for target_name in grant.resource_names or (None,):
                    add("pod_exec", "Pod", target_name, grant.binding_namespace,
                        ("create pods/exec (core API group)",),
                        ("A matching existing Pod and executable container are required.",),
                        ("target Pod inventory",
                         "container availability and runtime execution result"))
            for pod in targets:
                state, token_missing = _pod_token_state(pod, accounts)
                add("pod_exec", "Pod", pod.name, pod.namespace,
                    ("create pods/exec (core API group)",),
                    ("Pod/container must be running and exec accepted by API/runtime.",
                     f"ServiceAccount token mount state: {state}.",
                     "Command execution does not itself prove access to the Pod's API token."),
                    ("runtime Pod/container state at assessment time",
                     "exec authorization/admission and execution result") + token_missing)

        if "pod_ephemeral_container_injection" in grant.risk_indicators:
            targets = [pod for pod in pods if any(
                grant_allows_resource(
                    grant, verb=verb, api_group="", resource="pods/ephemeralcontainers",
                    namespace=pod.namespace, resource_name=pod.name,
                )
                for verb in ("update", "patch")
            )]
            if not targets:
                for target_name in grant.resource_names or (None,):
                    allowed_verbs = tuple(
                        verb for verb in ("update", "patch")
                        if grant_allows_resource(
                            grant, verb=verb, api_group="", resource="pods/ephemeralcontainers",
                            namespace=grant.binding_namespace, resource_name=target_name,
                        )
                    )
                    if allowed_verbs:
                        add(
                            "pod_ephemeral_container_injection", "Pod", target_name,
                            grant.binding_namespace,
                            tuple(f"{verb} pods/ephemeralcontainers (core API group)"
                                  for verb in allowed_verbs),
                            ("A matching existing Pod is required; ephemeral containers are "
                             "added through a dedicated Pod subresource.",
                             "Admission policy and Pod Security admission may reject the "
                             "ephemeral container specification.",
                             "An injected container can inspect the Pod's shared namespaces "
                             "or mounted resources depending on Pod configuration."),
                            ("target Pod identity and current runtime state",
                             "ephemeral container specification and admission result",
                             "successful container start and resulting access"),
                        )
            for pod in targets:
                allowed_verbs = tuple(
                    verb for verb in ("update", "patch")
                    if grant_allows_resource(
                        grant, verb=verb, api_group="", resource="pods/ephemeralcontainers",
                        namespace=pod.namespace, resource_name=pod.name,
                    )
                )
                add(
                    "pod_ephemeral_container_injection", "Pod", pod.name, pod.namespace,
                    tuple(f"{verb} pods/ephemeralcontainers (core API group)"
                          for verb in allowed_verbs),
                    ("Ephemeral containers can be added to an existing Pod without changing "
                     "the ordinary Pod update permissions.",
                     "Admission policy, Pod Security admission, container runtime, and "
                     "the requested debug-container configuration determine feasibility.",
                     "Process visibility and access to mounted resources depend on Pod "
                     "namespace sharing and volume configuration."),
                    ("current Pod runtime state",
                     "ephemeral container specification and admission result",
                     "successful container start and resulting access"),
                )

        if "read_secrets" in grant.risk_indicators:
            target_namespace = (
                None if grant.cluster_scoped else grant.binding_namespace
            )
            for target_name in grant.resource_names or (None,):
                allowed_verbs = tuple(
                    verb for verb in ("get", "list", "watch")
                    if grant_allows_resource(
                        grant, verb=verb, api_group="", resource="secrets",
                        namespace=target_namespace, resource_name=target_name,
                    )
                )
                if allowed_verbs:
                    add("sensitive_secret_read", "Secret", target_name, target_namespace,
                        tuple(f"{verb} secrets (core API group)" for verb in allowed_verbs),
                        ("Secret data is not imported or exposed by this analyzer.",
                         "Secret read permission is sensitive access, not by itself "
                         "proof of privilege escalation.",
                         "Name-restricted list/watch requests require a matching "
                         "metadata.name field selector."),
                        ("specific Secret identity and runtime read evidence",))

        if "rbac_mutation" in grant.risk_indicators:
            for resource, target_kind, target_namespace in (
                ("roles", "Role", grant.binding_namespace),
                ("clusterroles", "ClusterRole", None),
            ):
                for verb in ("bind", "escalate"):
                    names = grant.resource_names or (None,)
                    for target_name in names:
                        if grant_allows_resource(
                            grant, verb=verb, api_group="rbac.authorization.k8s.io",
                            resource=resource, namespace=target_namespace,
                            resource_name=target_name,
                        ):
                            add(f"rbac_{verb}", target_kind, target_name, target_namespace,
                                (f"{verb} {resource}",),
                                ("Kubernetes RBAC bind/escalate checks apply to the target role.",
                                 "The special verb does not prove a role was changed or bound."),
                                ("target role identity and effective permissions",
                                 "authorization/admission decision for attempted RBAC change"))
                for target_name in (None, *grant.resource_names):
                    allowed_verbs = tuple(
                        verb for verb in ("create", "update", "patch")
                        if (verb != "create" or target_name is None)
                        and grant_allows_resource(
                            grant, verb=verb, api_group="rbac.authorization.k8s.io",
                            resource=resource, namespace=target_namespace,
                            resource_name=target_name,
                        )
                    )
                    if allowed_verbs:
                        add("rbac_role_mutation", target_kind, target_name, target_namespace,
                            tuple(f"{verb} {resource}" for verb in allowed_verbs),
                            ("Kubernetes prevents unauthorized privilege escalation through "
                             "role-rule changes unless the actor has sufficient existing rights "
                             "or the escalate verb.",
                             "Permission does not prove a role mutation was "
                             "attempted or accepted."),
                            ("target role rules before and after mutation",
                             "effective authorization and admission decision"))

        if "rbac_binding_mutation" in grant.risk_indicators:
            for resource, target_kind, target_namespace in (
                ("rolebindings", "RoleBinding", grant.binding_namespace),
                ("clusterrolebindings", "ClusterRoleBinding", None),
            ):
                for target_name in (None, *grant.resource_names):
                    allowed_verbs = tuple(
                        verb for verb in ("create", "update", "patch")
                        if (verb != "create" or target_name is None)
                        and grant_allows_resource(
                            grant, verb=verb, api_group="rbac.authorization.k8s.io",
                            resource=resource, namespace=target_namespace,
                            resource_name=target_name,
                        )
                    )
                    if allowed_verbs:
                        add("rbac_binding_mutation", target_kind, target_name, target_namespace,
                            tuple(f"{verb} {resource}" for verb in allowed_verbs),
                            ("Additional bind authorization may be required to grant permissions "
                             "beyond current rights.",
                             "RoleBinding is namespace-scoped; "
                             "ClusterRoleBinding is cluster-scoped."),
                            ("target roleRef and subjects",
                             "bind authorization and admission result"))

        if "impersonation" in grant.risk_indicators:
            impersonation_rules = (
                ("", "users", "impersonate", "User", None),
                ("", "groups", "impersonate", "Group", None),
                ("", "serviceaccounts", "impersonate", "ServiceAccount",
                 grant.binding_namespace),
                ("authentication.k8s.io", "users", "impersonate:user-info", "User", None),
                ("authentication.k8s.io", "groups", "impersonate:user-info", "Group", None),
                ("authentication.k8s.io", "serviceaccounts", "impersonate:serviceaccount",
                 "ServiceAccount", grant.binding_namespace),
                ("authentication.k8s.io", "nodes", "impersonate:arbitrary-node", "Node", None),
                ("authentication.k8s.io", "nodes", "impersonate:associated-node", "Node", None),
            )
            for api_group, resource, verb, target_kind, _ in impersonation_rules:
                if not _matches(grant.api_groups, api_group):
                    continue
                if not _matches(grant.resources, resource) or not _matches(grant.verbs, verb):
                    continue
                if target_kind in {"User", "Group", "Node"} and not grant.cluster_scoped:
                    continue
                if verb == "impersonate:associated-node" and grant.subject_kind != "ServiceAccount":
                    continue
                permission_namespace = None
                if target_kind == "ServiceAccount":
                    # Both legacy and constrained ServiceAccount impersonation
                    # permissions are evaluated in the RoleBinding namespace.
                    # Only legacy core-API impersonation retains that namespace
                    # as the target namespace; constrained impersonation's
                    # identity grant scope does not identify the target SA namespace.
                    permission_namespace = (
                        grant.binding_namespace
                        if grant.binding_kind == "RoleBinding" else None
                    )
                target_names = list(grant.resource_names) or [None]
                target_namespace = (
                    grant.binding_namespace
                    if target_kind == "ServiceAccount"
                    and api_group == ""
                    and grant.binding_kind == "RoleBinding"
                    else None
                )

                for target_name in target_names:
                    if not grant_allows_resource(
                        grant, verb=verb, api_group=api_group, resource=resource,
                        namespace=(
                            permission_namespace
                            if target_kind == "ServiceAccount" else target_namespace
                        ),
                        resource_name=target_name,
                    ):
                        continue
                    associated_node = verb == "impersonate:associated-node"
                    add("identity_impersonation", target_kind, target_name, target_namespace,
                        (f"{verb} {resource} ({api_group or 'core'} API group)",),
                        ("Impersonation changes the request identity; it is not token theft.",
                         "The authenticated actor, impersonated identity and authorization "
                         "decision for subsequent requests are not verified.",
                         "Constrained impersonation may additionally require a matching "
                         "impersonate-on action permission; feature-gate state is not imported.")
                        + (("Associated-node mode requires the authenticated ServiceAccount "
                            "to be bound to the target Node.",) if associated_node else ()),
                        ("successful request using impersonation headers",
                         "effective permissions of the impersonated identity")
                        + (("ServiceAccount node-name extra and matching target Node identity",)
                           if associated_node else ()))

    # Correlate constrained impersonation's identity and action grants by exact subject.
    identity_modes = (
        ("users", "impersonate:user-info", "user-info", "User"),
        ("groups", "impersonate:user-info", "user-info", "Group"),
        ("serviceaccounts", "impersonate:serviceaccount", "serviceaccount", "ServiceAccount"),
        ("nodes", "impersonate:arbitrary-node", "arbitrary-node", "Node"),
        ("nodes", "impersonate:associated-node", "associated-node", "Node"),
    )
    for identity_grant in resolved:
        actor_key = (
            identity_grant.subject_kind,
            identity_grant.subject_name,
            identity_grant.actor_namespace,
        )
        for resource, identity_verb, mode, target_kind in identity_modes:
            if not (
                _matches(identity_grant.api_groups, "authentication.k8s.io")
                and _matches(identity_grant.resources, resource)
                and _matches(identity_grant.verbs, identity_verb)
            ):
                continue
            if target_kind in {"User", "Group", "Node"} and not identity_grant.cluster_scoped:
                continue
            if mode == "associated-node" and identity_grant.subject_kind != "ServiceAccount":
                continue
            identity_names = identity_grant.resource_names or (None,)
            for action_grant in resolved:
                if (
                    action_grant.subject_kind,
                    action_grant.subject_name,
                    action_grant.actor_namespace,
                ) != actor_key:
                    continue
                if not action_grant.resources:
                    continue
                action_namespace = (
                    None if action_grant.cluster_scoped else action_grant.binding_namespace
                )
                action_verbs = tuple(
                    value for value in action_grant.verbs
                    if value.startswith(f"impersonate-on:{mode}:")
                )
                for encoded_verb in action_verbs:
                    action_verb = encoded_verb.removeprefix(f"impersonate-on:{mode}:")
                    if not action_verb:
                        continue
                    for action_resource in action_grant.resources:
                        for action_api_group in action_grant.api_groups:
                            action_names = (
                                (None,)
                                if action_verb in {"create", "deletecollection"}
                                else action_grant.resource_names or (None,)
                            )
                            for identity_name in identity_names:
                                for action_name in action_names:
                                    # The RBAC rule stores the constrained verb as
                                    # impersonate-on:<mode>:<verb>. Evaluate the resource
                                    # request against its decoded Kubernetes verb while
                                    # retaining the original grant for provenance.
                                    effective_action_grant = replace(
                                        action_grant, verbs=(action_verb,)
                                    )
                                    if not grant_allows_resource(
                                        effective_action_grant,
                                        verb=action_verb,
                                        api_group=action_api_group,
                                        resource=action_resource,
                                        namespace=action_namespace,
                                        resource_name=action_name,
                                    ):
                                        continue
                                    if len(paths) >= _MAX_PRIVILEGE_PATHS:
                                        raise ValueError(
                                            "Kubernetes privilege-path analysis exceeded "
                                            "50,000 candidates; split the inventory into "
                                            "smaller snapshots."
                                        )
                                    paths.append(KubernetesPrivilegePath(
                                        cluster_id=identity_grant.cluster_id,
                                        path_kind="constrained_impersonation_action",
                                        status="potential",
                                        actor_kind=identity_grant.subject_kind,
                                        actor_name=identity_grant.subject_name,
                                        actor_namespace=identity_grant.actor_namespace,
                                        target_kind=target_kind,
                                        target_name=identity_name,
                                        # A RoleBinding namespace is not the target SA namespace.
                                        target_namespace=None,
                                        binding_uid=identity_grant.binding_uid,
                                        role_uid=identity_grant.role_uid,
                                        rule_index=identity_grant.rule_index,
                                        required_permissions=(
                                            f"{identity_verb} {resource} "
                                            "(authentication.k8s.io API group)",
                                            f"{encoded_verb} {action_resource} "
                                            f"({action_api_group or 'core'} API group)",
                                        ),
                                        conditions=(
                                            "Identity and action grants belong to the same "
                                            "authenticated subject.",
                                            "The action permission is scoped by its own "
                                            "RoleBinding/ClusterRoleBinding and resource rule.",
                                            (
                                                "Name-restricted list/watch action grants "
                                                "require a matching metadata.name field selector."
                                                if action_grant.resource_names
                                                and action_verb in {"list", "watch"}
                                                else "Resource-name constraints follow the "
                                                "Kubernetes request verb semantics."
                                            ),
                                            "Constrained impersonation action grants are not bound "
                                            "to a particular target identity by Kubernetes.",
                                            "The ConstrainedImpersonation feature gate and "
                                            "API-server version/configuration are not "
                                            "established by this inventory.",
                                        ) + (
                                            ("The authenticated ServiceAccount must be bound "
                                             "to the target Node through its node-name extra.",)
                                            if mode == "associated-node" else ()
                                        ),
                                        missing_evidence=(
                                            "API-server version and ConstrainedImpersonation "
                                            "feature-gate state",
                                            "successful authenticated impersonation request",
                                            "authorization decision for the requested action",
                                        ) + (
                                            ("authenticated ServiceAccount node-name extra "
                                             "and matching target Node identity",)
                                            if mode == "associated-node" else ()
                                        ),
                                        action_binding_uid=action_grant.binding_uid,
                                        action_role_uid=action_grant.role_uid,
                                        action_rule_index=action_grant.rule_index,
                                        action_api_group=action_api_group,
                                        action_resource=action_resource,
                                        action_verb=action_verb,
                                        action_namespace=action_namespace,
                                        action_resource_name=action_name,
                                    ))

    return paths


def summarize_kubernetes_privilege_analysis(
    inventory: KubernetesInventory,
) -> dict[str, object]:
    """Return serializable RBAC evidence and candidate paths without persisting hypotheses."""
    grants = analyze_kubernetes_rbac(inventory)
    paths = analyze_kubernetes_privilege_paths(inventory, grants)
    return {
        "grant_count": len(grants),
        "grants": [asdict(grant) for grant in grants],
        "privilege_path_count": len(paths),
        "privilege_paths": [asdict(path) for path in paths],
        "analysis_kind": "static_inventory_rbac",
        "evidence_level": "configuration_derived",
        "confirmation_status": "not_confirmed",
        "planner_integration": "not_connected",
        "graph_persistence": "inventory_relationships_only",
        "hypotheses_persisted_as_attack_graph_edges": False,
    }
