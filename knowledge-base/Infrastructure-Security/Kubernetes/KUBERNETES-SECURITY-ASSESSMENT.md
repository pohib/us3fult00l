---
kb_id: aptt.infrastructure.kubernetes.security-assessment
title: Kubernetes security assessment
category: Infrastructure-Security/Kubernetes
tags: [kubernetes, rbac, pod-security, network-policy, secrets]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Security
    publisher: Kubernetes Documentation
    url: https://kubernetes.io/docs/concepts/security/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Kubernetes security assessment

## Establish context first

Record cluster identity, Kubernetes version, cloud/provider distribution, context name, namespace, collection identity, and whether evidence is from the control plane, worker node, admission layer, or workload. A cluster-wide conclusion cannot be drawn from one namespace or a single service account.

## Assessment domains

1. **API and identity:** API server exposure, authentication configuration, RBAC roles/bindings, service-account token use, impersonation rights, and stale bindings.
2. **Workload isolation:** Pod Security Standards, privileged containers, host namespaces, hostPath mounts, Linux capabilities, seccomp profile, runAsNonRoot, read-only root filesystem, and resource limits.
3. **Secrets and encryption:** secret access RBAC, encryption at rest for control-plane data, external secret stores, secret rotation, and accidental exposure through manifests/logs.
4. **Network boundaries:** NetworkPolicy coverage, ingress/egress rules, namespace boundaries, service exposure, and actual CNI enforcement. A NetworkPolicy object has no effect unless the network implementation enforces it.
5. **Admission and supply chain:** admission controllers/policies, image provenance, registry trust, immutable image references, and deployment controls.
6. **Audit and detection:** API audit policy, retention, integrity, collection destination, alert coverage, and time synchronization.
7. **Nodes and control plane:** patching, kubelet/API access, node identity, cloud IAM integration, etcd/control-plane protection, and administrative access paths.

## Read-only collection examples

Use a known context and namespace; do not change cluster state during evidence gathering.

```sh
kubectl config current-context
kubectl version
kubectl get namespaces
kubectl get roles,rolebindings -A
kubectl get clusterroles,clusterrolebindings
kubectl get networkpolicies -A
kubectl get pods -A -o wide
```

For permission review, record the identity being evaluated and use read-only authorization checks such as `kubectl auth can-i --list --namespace <namespace>`. Do not treat a single result as a complete effective-permissions graph.

## Interpretation and limitations

- An RBAC RoleBinding may bind a ClusterRole within one namespace; a ClusterRoleBinding is cluster-wide. Resolve subjects and inheritance before reporting.
- A Pod Security label or admission policy is only effective if it is enforced for the relevant namespace/workload and exceptions are understood.
- Kubernetes Secrets are not automatically encrypted at rest merely because they are represented as Secret objects; inspect the control-plane encryption configuration.
- NetworkPolicy presence does not prove traffic is restricted; confirm CNI support and effective policy selection.
- A vulnerable image finding needs image digest, package/version evidence, and runtime applicability.

## APTT integration

Knowledge and read-only command guidance only. No Kubernetes adapter is implied. Planner must request cluster/context/namespace and identity details before generating a concrete follow-up, and must not run mutation commands such as apply, patch, delete, exec, or rollout during passive inventory.
