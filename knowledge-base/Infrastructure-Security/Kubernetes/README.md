# Kubernetes security assessment

## Scope

Assess API/control-plane exposure, authentication, RBAC, service accounts, nodes, workload security contexts, admission controls, network policy enforcement, secrets, image provenance, and audit telemetry. Record cluster/provider/version, context, namespace coverage, collection identity, and managed-control-plane limitations.

## Assessment workflow

1. Verify cluster identity and read-only collection context.
2. Map RBAC subjects, bindings, verbs, resources, and privilege-bearing permissions.
3. Inventory workloads, service accounts, pod security contexts, mounts, and image digests.
4. Review admission enforcement, NetworkPolicy/CNI behavior, secrets access, and audit coverage.
5. Correlate cluster evidence with cloud IAM, node/runtime posture, and supply-chain artifacts.
6. Separate declared controls from runtime-enforced behavior.

## Articles

- [Kubernetes cluster and workload security assessment](KUBERNETES-SECURITY-ASSESSMENT.md)

## APTT integration

Current material supports imported manifests, RBAC exports, audit artifacts, and evidence analysis. It does not imply a native Kubernetes execution adapter.
