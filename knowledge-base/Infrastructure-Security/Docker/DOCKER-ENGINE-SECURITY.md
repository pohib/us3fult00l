---
kb_id: aptt.infrastructure.docker.engine-security
title: Docker Engine and container boundary security assessment
category: Infrastructure-Security/Docker
tags: [docker, containers, daemon, rootless, namespaces, capabilities, seccomp]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Docker Engine security
    publisher: Docker
    url: https://docs.docker.com/engine/security/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Rootless mode
    publisher: Docker
    url: https://docs.docker.com/engine/security/rootless/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Protect the Docker daemon socket
    publisher: Docker
    url: https://docs.docker.com/engine/security/protect-access/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Docker Engine and container boundary security assessment

## Purpose and scope
Evaluate boundaries among Docker clients, daemon, host kernel, images, containers, networks, volumes, registries, and orchestration. Record Engine version, host OS/kernel, rootful/rootless mode, storage/network drivers, daemon endpoint, context, and collection privileges. Container isolation is not equivalent to a VM boundary.

## Daemon and API exposure
- Identify daemon sockets, TCP listeners, contexts, socket proxies, systemd activation, and remote management endpoints.
- Determine which users/services can access the Unix socket or TCP API. Access to a rootful daemon is commonly equivalent to powerful host control; docker-group membership is privileged.
- Review TLS client authentication, firewall exposure, authorization plugins, and reverse proxies for remote access.
- Inspect automation for untrusted parameters that can create privileged containers, mount host paths, or alter networking.
- Do not expose the daemon API to untrusted networks; a non-default port is not a security control.

## Host and runtime boundary
Review kernel support, namespaces, cgroups, user namespaces, AppArmor/SELinux, seccomp, capabilities, and runtime configuration. Compare rootful and rootless mode, recording operational constraints. Rootless reduces daemon/runtime privilege but does not remove kernel, filesystem, network, or configuration risks.
For each container inspect privileged mode, capabilities, no-new-privileges, user/group, read-only root filesystem, seccomp/LSM profile, host PID/network/IPC namespaces, device mappings, dangerous mounts, Docker socket mounts, resource limits, exposed ports, and network attachments.

## Images and supply chain
Record immutable image digest, registry, provenance/signature status, build source, base image, package inventory, age, and scan timestamp. Prefer minimal trusted images, non-root users, pinned digests, verified provenance, and timely rebuilds. Review Dockerfiles and pipelines for secret leakage, untrusted build contexts, mutable dependencies, privileged build agents, cache contamination, and unreviewed external images. A vulnerable package in an image is not automatically reachable in a running workload.

## Assessment workflow
1. Establish host and Docker context; identify daemon endpoint and authorization boundary.
2. Collect daemon configuration, version, runtime details, socket permissions, listener exposure, and user/group access.
3. Inventory containers, images, networks, volumes, plugins, and build configuration with immutable identifiers.
4. Inspect container security settings against workload requirements.
5. Trace mounts and socket access to identify host-control paths and controlling principals.
6. Review image provenance, digest, package inventory, signatures, and vulnerability findings.
7. Assess network segmentation, published ports, inter-container reachability, and egress with bounded read-only checks.
8. Correlate findings with host logs, daemon events, orchestration configuration, and workload ownership.

## Evidence and interpretation
Preserve sanitized docker info, daemon configuration, version output, container inspect JSON, image digests, mount/network metadata, Dockerfile snippets, socket permissions, and audit records. Redact environment secrets, registry credentials, tokens, and bind-mount contents. A privileged flag, host mount, or daemon socket is a high-risk indicator; confirm reachability and controlling principal before reporting a demonstrated compromise path.

## False positives and limitations
Some capabilities, mounts, or namespace sharing may be workload requirements. Rootless mode has networking/storage/device constraints. UID 0 inside a container alone does not prove host root access; evaluate user namespace mapping, capabilities, runtime, kernel boundary, and mounts. Image scan results do not prove exploitability or runtime reachability.

## Remediation
Restrict daemon control to trusted administrators, protect remote APIs with authenticated TLS and network controls, use rootless mode where suitable, avoid privileged containers and unnecessary capabilities, use non-root users and read-only filesystems, constrain mounts/devices, enforce seccomp and LSM profiles, set resource limits, isolate networks, protect secrets, pin/verify images, and continuously rebuild and scan workloads.

## APTT integration and maturity
Reference/evidence-guidance article. APTT may import Docker inventory, inspect output, SBOMs, image scan results, and configuration artifacts. No native Docker execution adapter is implied. Future adapters must distinguish host inventory from daemon control, expose read-only profiles separately from mutation-capable actions, preserve image digests/host context, and apply the Engagement action policy.

## Related material
- [Docker category overview](README.md)
- [Software supply-chain assessment](../../DevSecOps/SCA/SOFTWARE-SUPPLY-CHAIN-ASSESSMENT.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
