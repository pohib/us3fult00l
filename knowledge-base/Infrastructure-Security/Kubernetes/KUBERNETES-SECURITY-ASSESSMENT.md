---
kb_id: aptt.infrastructure.kubernetes.security-assessment
title: Kubernetes cluster and workload security assessment
category: Infrastructure-Security/Kubernetes
tags: [kubernetes, rbac, pods, networkpolicy, admission, secrets, etcd]
status: reviewed
version: 4
created: 2026-12-04
updated: 2026-12-14
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Security Checklist
    publisher: Kubernetes
    url: https://kubernetes.io/docs/concepts/security/security-checklist/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Application Security Checklist
    publisher: Kubernetes
    url: https://kubernetes.io/docs/concepts/security/application-security-checklist/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Security concepts
    publisher: Kubernetes
    url: https://kubernetes.io/docs/concepts/security/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Kubernetes cluster and workload security assessment

## Purpose and context
Assess API/control plane, node boundary, identity and authorization, workloads, network segmentation, secrets, admission controls, images, and audit telemetry. Record distribution/provider, cluster/server version, cloud account/project, region, node OS/runtime, namespaces, collection identity, and whether access is direct or mediated. Managed control planes may hide host-level configuration; mark unavailable evidence as a coverage limitation.

## API server and control plane
Identify API endpoints, network exposure, authentication, certificate lifecycle, and authorized client identities. Review authorization mode and effective RBAC bindings, including cluster roles, namespace roles, groups, service accounts, and impersonation. Examine audit policy/retention, etcd encryption and backups, control-plane support status, admission chain/webhooks, failure policies, certificate validation, node registration, kubelet access, and NodeRestriction where applicable.

## RBAC and identity
For each Role, ClusterRole, RoleBinding, and ClusterRoleBinding record subjects, resources, verbs, namespaces, aggregation, and binding source. Pay special attention to wildcard permissions, secrets access, workload creation/update, exec/attach/port-forward, impersonation, token creation, CSR approval, and role/binding modification. These can create escalation paths, but exploitability depends on admission, namespace boundaries, workload privileges, and reachable resources. Review service-account token automounting, token audience/lifetime, workload identity, external identity providers, and stale bindings. A namespace alone is not a strong security boundary.

## Workload and pod configuration
Inspect Pod/Deployment/StatefulSet/DaemonSet/Job/CronJob specs and runtime state:
- securityContext: runAsNonRoot, runAsUser/group, allowPrivilegeEscalation, capabilities, seccomp, readOnlyRootFilesystem;
- privileged containers, hostNetwork/hostPID/hostIPC, hostPath, devices, proc/sys mounts, and runtime socket mounts;
- service account, token automount, secret/config mounts, environment references, projected volumes;
- resource requests/limits, ephemeral storage, probes, lifecycle hooks, quotas;
- image registry/digest, signature/provenance, pull policy, and scan status.
Evaluate Pod Security Admission labels, exemptions, policy engines, and namespace defaults. A policy installed in a cluster does not prove all namespaces are covered.

## Network and secrets
Map Services, Ingress/Gateway, NetworkPolicies, CNI enforcement, DNS, egress, and cross-namespace traffic. A NetworkPolicy has no effect unless the network implementation enforces it. Verify default-deny and allow rules using configuration evidence and bounded connectivity tests. Review Secret exposure through RBAC, etcd encryption, backups, logs, environment variables, mounts, and external secret providers. ConfigMaps are not a secure secret store. Record secret metadata/access paths, never secret values.

## Assessment workflow
1. Establish cluster identity and read-only collection context; do not export kubeconfig credentials.
2. Collect version, namespaces, nodes, API endpoint metadata, admission configuration, and audit settings.
3. Export RBAC objects and build subject-to-binding-to-permission paths.
4. Inventory workloads and evaluate pod security context, service account, mounts, images, and resource controls.
5. Map ingress, services, network policies, DNS, and egress; distinguish policy declaration from effective enforcement.
6. Review secret access and encryption without retrieving secret contents.
7. Correlate findings with audit logs, cloud IAM, node/runtime posture, image provenance, and ownership.
8. Validate hypotheses with read-only or explicitly bounded tests. Do not create privileged pods, alter RBAC, or access secrets merely to prove a finding unless the separate action policy permits that exact operation.

## Controller ownership and workload correlation
Kubernetes ownerReferences are resolved by immutable UID together with exact kind, name, and namespace. Only one reference marked `controller: true` is treated as controller ownership; non-controller references remain informational. Multiple controller references, missing owners, identity mismatches, cycles, and over-depth chains are reported as unresolved evidence gaps rather than inferred workload links. DaemonSet, StatefulSet, Deployment/ReplicaSet, Job, and CronJob chains must preserve their intermediate controller objects. A Pod's owner chain does not prove that a controller caused a change, that a Pod is reachable, or that its ServiceAccount token was available.

## Temporal audit and ServiceAccount correlation
Compare successive, same-cluster inventory snapshots with sanitized Kubernetes audit events. Audit correlation requires exact object UID, API group/resource, namespace/name, operation, a successful ResponseComplete status, and a timestamp inside the declared capture window. Controller-chain correlation follows only unambiguous ownerReference UID chains; intermediate ReplicaSet/Job objects may be resolved from the adjacent snapshot when they are absent from the current export. A missing event or non-monotonic event order becomes an evidence gap and a non-executable follow-up recommendation. Neither audit usernames nor event ordering establish controller identity or causation.

Workload ServiceAccount analysis joins template and observed Pod identities to added/modified RBAC grant deltas. It highlights changes that deserve independent authorization validation; it does not prove token possession, effective access, or permission use. Removed grants are retained in the snapshot delta but do not generate escalation-validation recommendations. Review effective authorization decisions and runtime identity evidence separately.

## Evidence and interpretation
Preserve sanitized YAML/JSON, resource UIDs, namespaces, labels, image digests, role/binding paths, policy versions, timestamps, audit event IDs, and collection principal. Redact tokens, kubeconfig credentials, secret data, private keys, and sensitive environment values. Report configuration evidence separately from runtime-confirmed reachability or privilege transition.

## False positives and blind spots
Managed providers abstract some control-plane settings. RBAC wildcards may be constrained by admission or external policy. NetworkPolicy may be unsupported or unenforced by the CNI. Pod security labels may have exemptions. A non-root container can still have dangerous capabilities or host mounts; a root container may be constrained by user namespaces and runtime policy. Missing audit events can reflect policy exclusions or retention gaps.

## Remediation
Restrict API exposure, use strong identity and least-privilege RBAC, limit workload creation and role-management permissions, disable unnecessary service-account token mounts, enforce Pod Security Admission, use non-root/restricted contexts, minimize capabilities and host mounts, apply effective NetworkPolicies, encrypt secrets at rest, protect audit logs, pin/verify images, and separate workloads by sensitivity.

## APTT integration and maturity
Reference/evidence-guidance article. APTT can link imported manifests, RBAC exports, audit artifacts, image/SBOM findings, and cloud identity evidence to an Engagement. No native Kubernetes execution adapter is implied. Future collectors must declare cluster/context identity, namespaces, read-only permissions, API rate limits, redaction behavior, and managed/self-hosted control-plane coverage.

## Related material
- [Kubernetes category overview](README.md)
- [Docker Engine security](../Docker/DOCKER-ENGINE-SECURITY.md)
- [Software supply-chain assessment](../../DevSecOps/SCA/SOFTWARE-SUPPLY-CHAIN-ASSESSMENT.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
