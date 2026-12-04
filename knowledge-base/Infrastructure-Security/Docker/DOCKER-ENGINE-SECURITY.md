---
kb_id: aptt.infrastructure.docker.engine-security
title: Docker Engine security assessment
category: Infrastructure-Security/Docker
tags: [docker, containers, daemon, rootless, isolation]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Docker Engine security
    publisher: Docker Documentation
    url: https://docs.docker.com/engine/security/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Rootless mode
    publisher: Docker Documentation
    url: https://docs.docker.com/engine/security/rootless/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Docker Engine security assessment

## Threat model

Container isolation depends on the host kernel, namespaces, cgroups, daemon access, container configuration, and enabled kernel security controls. A container is not a virtual machine boundary. The Docker daemon commonly has root-level authority; access to its control socket can therefore be equivalent to powerful host control.

## Review areas

- **Daemon exposure:** Unix socket permissions, membership of the docker group, remote API listeners, TLS configuration, and any API proxy.
- **Container privilege:** privileged mode, added Linux capabilities, host PID/network/IPC namespaces, devices, and user namespace configuration.
- **Filesystem:** host bind mounts, writable host paths, sensitive socket mounts, read-only root filesystems, and mounted secrets.
- **Identity:** container user, UID/GID mapping, rootless mode, and unnecessary setuid/file capabilities.
- **Kernel controls:** seccomp profile, AppArmor/SELinux enforcement, namespaces, cgroups, and host kernel patch level.
- **Image supply chain:** trusted registries, immutable digests, provenance/signature policy, image age, package inventory, and vulnerability findings.
- **Runtime:** published ports, network attachment, health checks, resource limits, logging, and secret exposure through environment/configuration.

## Read-only evidence

Record Docker Engine/client versions, daemon configuration, security options, container inspect output, image digests, mount definitions, effective capabilities, network bindings, and host security-module state. Preserve the collection host and daemon context. Example inventory commands:

```sh
docker info
docker ps --no-trunc
docker inspect <container-id>
```

Do not copy secret values from inspect output into reports. Redact credentials and retain only the evidence needed to establish exposure.

## Risk interpretation

- A mounted host path is not automatically exploitable; assess its path, mode, permissions, and process identity.
- A container running as UID 0 is not alone proof of host-root access; namespaces, capabilities, daemon configuration, and mounts matter.
- Docker socket access is highly sensitive because the daemon can create containers with powerful host integrations.
- Rootless mode reduces daemon/runtime privilege but does not remove application vulnerabilities or all kernel/container risks.
- A published port is an exposure observation; verify the listener, host firewall, network path, and intended service.

## APTT integration

This article supports infrastructure evidence interpretation and deterministic follow-up planning. It does not imply a Docker execution adapter. Any command proposal must be read-only by default, tied to a known host/daemon, and marked as operator guidance unless an exact supported adapter profile exists.
