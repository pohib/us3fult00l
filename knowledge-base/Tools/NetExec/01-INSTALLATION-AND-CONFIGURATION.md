---
kb_id: aptt.tools.netexec.installation
title: NetExec installation and configuration
category: Tools/NetExec
tags: [netexec, nxc, installation, kali, linux, windows, configuration]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: NetExec installation
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/installation
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: Installation on Unix
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/installation/installation-on-unix
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: NetExec releases
    publisher: NetExec project
    url: https://github.com/Pennyw0rth/NetExec/releases
    source_type: primary-release
    accessed: 2026-12-04
    reliability: high
---

# NetExec installation and configuration

## Purpose

This chapter covers installation provenance and basic validation. NetExec is commonly invoked as `nxc`; older CrackMapExec instructions and paths are not automatically interchangeable. Confirm which executable is installed before following examples.

## Installation sources

Prefer the project's official documentation and release artifacts. On Unix-like systems, the project documents installation through isolated Python application tooling (including pipx) and its supported package workflow. Kali may also provide a distribution package; its version can lag upstream, so record the actual installed version rather than assuming it matches current wiki examples.

Do not install an unreviewed fork or run a remote install script as root. Use an isolated environment where practical, preserve package provenance, and follow the current official instructions for the chosen platform. Windows installation options and standalone artifacts are documented separately by the project; do not assume every protocol feature has identical platform support.

## Verify the installed executable

Run local help/version commands before connecting to any target:

```bash
command -v nxc
nxc --version
nxc --help
nxc smb --help
nxc ldap --help
```

If the installed package exposes a different command name, follow that package's documented entry point. Save the version output with assessment metadata. Protocol-specific help is authoritative for the local build; a wiki page may describe a newer release.

## Configuration baseline

- Keep the executable and its Python dependencies isolated from APTT's own runtime.
- Record installation source, package version, executable path, operating system, and date.
- Use a dedicated, non-privileged operator account unless a specific collection step requires otherwise.
- Do not place reusable passwords, NTLM hashes, Kerberos tickets, or private keys in shell history, screenshots, issue reports, or APTT logs.
- Review proxy, DNS, time synchronization, certificate validation, and local firewall settings before diagnosing protocol failures.
- Do not assume that installing NetExec grants it permission to access any target. Target eligibility is determined by the APTT engagement policy and the operator's rules of engagement.

## Upgrade and rollback

Before upgrading, record the old version and package source. Review release notes and breaking changes, then validate the new version against a non-production test environment. Preserve the NetExec workspace database before migrations or upgrades if it contains assessment evidence. Never delete its data directory as a generic troubleshooting step.

## APTT integration status

APTT currently catalogs NetExec as a planned integration. It does not install, update, or launch NetExec through the GUI/CLI and does not guarantee that the binary is present. Use the Tools capability view to distinguish catalog presence from a detected executable or implemented adapter.
