# Docker Engine security

## Scope

Assess daemon access, host/runtime isolation, container privileges, namespaces, capabilities, mounts, image supply chain, network exposure, secrets, and operational telemetry. Record Engine/runtime version, host kernel, rootful/rootless mode, context, and daemon endpoint.

## Assessment workflow

1. Identify daemon sockets/listeners and principals able to control them.
2. Inventory containers, images, networks, volumes, plugins, and immutable image digests.
3. Review privilege, capabilities, namespaces, seccomp/LSM, user mapping, mounts, and socket exposure.
4. Inspect image provenance, build inputs, package inventory, secrets, and scan freshness.
5. Validate network reachability with bounded read-only checks and correlate with host logs.
6. Report configuration indicators separately from demonstrated host-boundary compromise.

## Articles

- [Docker Engine and container boundary security assessment](DOCKER-ENGINE-SECURITY.md)

## APTT integration

Reference and import guidance only; this category does not imply a native Docker execution adapter. Future collectors must distinguish host inventory from daemon control and read-only inspection from mutation-capable operations.
