---
kb_id: aptt.endpoint.linux.security-assessment
title: Linux endpoint security and configuration assessment
category: Endpoint-Security/Linux-Workstations
tags: [linux, endpoint, apparmor, selinux, ssh, nftables, packages, hardening]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: not-reviewed
review_interval_days: 180
sources:
  - title: Ubuntu security features
    publisher: Canonical
    url: https://documentation.ubuntu.com/security/security-features/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: AppArmor
    publisher: Canonical
    url: https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Firewall
    publisher: Canonical
    url: https://documentation.ubuntu.com/security/security-features/network/firewall/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Security updates
    publisher: Canonical
    url: https://documentation.ubuntu.com/security/security-updates/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Linux endpoint security and configuration assessment

## Purpose and applicability

Assess a Linux workstation or server using evidence tied to its distribution, release, kernel, package manager, service manager, and security framework. Do not assume Ubuntu, Debian, RHEL-family distributions, SUSE, and immutable/container-focused systems share defaults or file paths. Record collection account and privilege level: unprivileged output is not equivalent to root-visible configuration.

The workflow is read-only by default. Configuration changes, service restarts, package installation, firewall edits, and policy-mode changes are remediation actions and must not be mixed into evidence collection.

## Platform and package identity

Collect distribution ID, release, codename, architecture, kernel, boot parameters, installed package names and full package revisions, enabled repositories, repository signing configuration, package pinning/hold state, security support status, and vendor advisories for the exact release and package build.

Read-only starting commands:
- cat /etc/os-release
- uname -a
- uname -m
- systemctl --version
- dpkg-query -W -f='\${binary:Package}\\t\${Version}\\n'
- rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n'

Run only the package-manager command supported by the target. Do not compare upstream version strings without distribution context. Vendors may backport fixes while retaining an earlier-looking upstream version. Preserve the full package revision and map it to the distribution advisory and changelog.

## Accounts, privilege boundaries, and authentication

Review local users and groups, UID 0 accounts, interactive shells, locked/expired accounts, sudo policy, privileged groups, SSH authorized keys, PAM stack, password aging, and authentication logs. Avoid exporting password hashes or private keys. Record ownership and access mode for sensitive files rather than copying their contents.

Read-only starting commands:
- getent passwd
- getent group
- awk -F: '$3 == 0 {print $1 \":\" $3 \":\" $6 \":\" $7}' /etc/passwd
- sudo -n -l
- find /etc/sudoers.d -maxdepth 1 -type f -printf '%m %u:%g %p\\n' 2>/dev/null
- sshd -T

These commands have different privilege and platform requirements. sudo -n -l may fail when the current identity cannot query policy without interaction; record that limitation rather than interpreting it as absence of privilege.

For SSH, review effective configuration including included files, root login, password and keyboard-interactive authentication, public-key algorithms, host keys, forwarding, agent forwarding, allowed users/groups, and access restrictions. A banner/version string alone is not a reliable vulnerability determination.

## Services, network exposure, and firewall

Inventory listening sockets, enabled services, service unit overrides, and processes bound to wildcard or externally reachable interfaces.

Read-only starting commands:
- ss -lntup
- systemctl list-unit-files --type=service --state=enabled
- systemctl --failed
- ip address show
- ip route show
- nft list ruleset

nft list ruleset may require elevated privileges and can be empty or unavailable when another firewall frontend manages rules. On Ubuntu, UFW may act as a frontend to Netfilter; do not infer that the host is unfiltered merely because one command reports no rules. Capture the active backend and effective ruleset. Correlate host firewall evidence with cloud security groups, hypervisor controls, and network ACLs.

## Mandatory access control and process confinement

Identify active Linux Security Modules and their enforcement state. On Ubuntu, AppArmor is commonly the default MAC framework; other distributions may use SELinux or another configuration. Do not assume a framework is enabled solely because its package is installed.

For AppArmor, collect profile state and enforcement mode using platform-supported tools such as aa-status; inspect denial events and profile coverage for exposed services. For SELinux, collect mode, policy type, labels, and recent AVC denials with the distribution supported tools. Distinguish enforcing, permissive/complain, disabled, and unconfined processes. A denial log is evidence of a blocked operation, not automatically a vulnerability.

Also review Linux capabilities, setuid/setgid files, writable service paths, systemd unit privileges, namespaces, seccomp, and container runtime boundaries. Prioritize ownership and execution context; a world-writable file is not by itself proof of a privilege-escalation path.

## Storage, secrets, and boot integrity

Review mounted filesystems and mount options, encryption state, permissions on sensitive directories, swap configuration, backup exposure, and secrets stored in environment files or service definitions. Do not read or export secret values unless explicitly needed and safely redacted. Record file metadata and secret-manager references instead.

Check Secure Boot and TPM posture where applicable, bootloader protection, kernel command line, and update/reboot policy. Interpret results against hardware capabilities and threat model; absence of Secure Boot on unsupported hardware is not a finding.

## Patch and vulnerability applicability

Correlate the full installed package revision with the distribution security tracker and vendor advisory. Record fixed package version, status (needed, pending, not affected, deferred, or unknown), release support status, and backport evidence. Separate upstream project version, distribution package version/revision, vendor security status, runtime component actually loaded by the service, and evidence that the vulnerable code path is reachable.

Do not mark a CVE applicable solely because a scanner matched an upstream version substring.

## Evidence, false positives, and limitations

Preserve command line, exit code, stdout/stderr, host identity, account/privilege level, timestamp, OS release, package database snapshot, and hashes of raw artifacts. Redact user identifiers where required and all secret material.

Common false positives include stale package databases, containers reporting host-like kernel information, vendor backports, inactive package versions, disabled services with stale files, and firewall rules managed by another frontend. Common blind spots include incomplete permissions, inaccessible namespaces, remote policy enforcement, missing audit retention, and unobserved transient processes.

## Remediation and retesting

Use the distribution supported package and configuration mechanisms. Apply security updates, remove unnecessary services, reduce privileged access, harden SSH, enforce appropriate MAC profiles, minimize capabilities, restrict network exposure, and protect secrets. Preserve a rollback path and validate application compatibility before changing enforcement policies or firewall rules.

Repeat the same read-only collection after remediation. Compare effective configuration, service exposure, package revisions, policy state, and audit events. Document exceptions and residual risks.

## APTT integration and maturity

This article is reference and operator-command guidance, not a claim that APTT can execute arbitrary host-shell commands. The current Linux package inventory recommendation is command guidance and is not an implemented execution adapter. Future endpoint adapters must bind to an explicit Access Context, preserve privilege level and host identity, collect bounded read-only evidence, and pass all action-policy checks. APTT should use package revision evidence for vendor-aware CVE correlation; it must not substitute a generic upstream-version comparison.

## Related material
- [Linux Workstations category overview](README.md)
- [Windows endpoint assessment](../Windows-Workstations/WINDOWS-ENDPOINT-SECURITY-ASSESSMENT.md)
- [Active Directory assessment](../Active-Directory/AD-SECURITY-ASSESSMENT.md)
- [CPE and vendor applicability](../../Vulnerability-Research/CPE-Matching/CPE-APPLICABILITY.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
