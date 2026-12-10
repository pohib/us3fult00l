---
kb_id: aptt.tools.netexec.impact-troubleshooting
title: NetExec operational impact and troubleshooting
category: Tools/NetExec
tags: [netexec, nxc, troubleshooting, impact, safety, pentest]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Selecting and using a protocol
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/selecting-and-using-a-protocol
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: Using credentials
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/using-credentials
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: NetExec issue tracker
    publisher: NetExec project
    url: https://github.com/Pennyw0rth/NetExec/issues
    source_type: primary-project
    accessed: 2026-12-04
    reliability: medium
---

# NetExec operational impact and troubleshooting

## Classify actions before running them

NetExec supports both collection and actions that can affect remote systems or accounts. Classify the exact protocol option and expected effect before use; a protocol name alone does not describe impact.

| Action class | Examples | Required handling |
|---|---|---|
| Passive/local preparation | Help/version inspection, reviewing saved output | No target interaction |
| Low-impact discovery | Narrow service/host metadata collection | Confirm target and rate boundaries |
| Authenticated read | Directory, share, or host metadata queries | Confirm account context and data-minimization rules |
| Authentication testing | Credential validation | Check account lockout and monitoring policy |
| High-impact authentication | Password spraying or brute force | Explicit approval, rate/time limits, lockout analysis, stop condition |
| Remote execution or mutation | Remote commands, service/task changes, file writes, account changes | Separate action approval, exact command review, cleanup and recovery plan |
| Sensitive collection | Credential material, DPAPI, secrets, private data | Separate classification, minimal collection, protected evidence storage |

The table is a planning aid. Inspect the exact module/option documentation and local help because the same protocol can expose operations with very different effects.

## Troubleshooting sequence

1. **Executable not found:** verify the installed package, PATH, and documented command name (`nxc`).
2. **Unknown option:** compare the command with `nxc <protocol> --help`; do not assume a wiki page matches the installed version.
3. **Name resolution failure:** verify DNS records, search suffix, and whether the target name resolves to the intended in-scope address.
4. **Connection timeout/refusal:** confirm route, firewall behavior, port, service state, and time window. A timeout does not prove the service is absent.
5. **Authentication failure:** verify domain versus local account context, username format, clock skew for Kerberos, credential validity, account state, and supported authentication mode. Do not respond by starting a spray.
6. **Authentication succeeds but enumeration fails:** check directory/share ACLs, requested operation, protocol options, and whether the identity has read access.
7. **Unexpected privilege indicator:** corroborate with the relevant local group, effective rights, or a separately approved harmless capability check.
8. **Database/workspace issue:** inspect the documented NetExec database utility and file permissions. Back up before repair; do not delete the workspace as a first step.
9. **Inconsistent results:** compare tool version, target identity, DNS resolution, timestamp, protocol, and authentication context.

## Operational stop conditions

Stop and reassess if:
- the target resolves outside the intended engagement;
- account lockouts, service instability, or unexpected load appear;
- the tool attempts a write or remote execution not included in the reviewed plan;
- credentials or sensitive data are exposed in logs;
- the result cannot be attributed to one target and one identity;
- the tool version or option semantics are unknown.

## Cleanup and reporting

Most read-only queries do not create remote artifacts, but do not assume every module is read-only. Track any files, services, scheduled tasks, registry values, accounts, or other state created by an action. Record cleanup attempts and independently verify restoration. Preserve residual items separately from remediation recommendations.

## APTT policy boundary

NetExec documentation does not grant permission. APTT's Scope, action/impact policy, approval configuration, and audit remain independent. Unscoped Assessment bypasses only target allowlist matching; it does not make an intrusive action safe or permitted. The current NetExec catalog entry has no execution adapter.
