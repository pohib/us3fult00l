---
kb_id: aptt.tools.impacket.execution-credential-risk
title: Impacket remote execution and credential-access risk
category: Tools/Impacket
tags: [impacket, remote-execution, secretsdump, ntlmrelayx, credentials, impact]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Impacket
    publisher: Fortra Core Security
    url: https://www.coresecurity.com/core-labs/impacket
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: MITRE ATT&CK — Impacket
    publisher: MITRE
    url: https://attack.mitre.org/software/S0357/
    source_type: primary-reference
    accessed: 2026-12-04
    reliability: high
  - title: Impacket source repository
    publisher: Fortra
    url: https://github.com/fortra/impacket
    source_type: primary-source
    accessed: 2026-12-04
    reliability: high
---

# Impacket remote execution and credential-access risk

## Tool families are not interchangeable

Impacket includes examples for remote execution, credential access, authentication relay, ticket handling, and protocol enumeration. Their impact varies substantially. Classify the exact script and operation before use.

| Capability family | Examples | Risk considerations |
|---|---|---|
| Remote execution | PsExec-like, WMI, DCOM, scheduled-task examples | May create services/tasks, write files, execute commands, and generate endpoint telemetry |
| Credential access | SAM/LSA/NTDS-related extraction examples | Exposes highly sensitive credential material; may require administrative or replication rights |
| Authentication relay | NTLM relay utilities | Can cause authentication to be forwarded to another service and modify access state |
| Kerberos ticket operations | Ticket request/conversion/creation examples | Handles reusable authentication material; some operations can impersonate identities |
| Password/account changes | Account/password management examples | Changes identity state and can cause lockouts or loss of access |
| Protocol enumeration | LDAP/RPC/SMB query examples | Usually lower impact, but still depends on permissions and data sensitivity |

## Pre-execution requirements

For remote execution, credential extraction, relay, ticket manipulation, or account changes, document:
- exact target and protocol endpoint;
- required privileges and evidence that they exist;
- precise operation and expected side effects;
- action/impact classification and configured approvals;
- endpoint/network monitoring expectations;
- temporary artifacts and cleanup/recovery steps;
- stop conditions and evidence retention.

Do not run these capabilities as a generic "check whether credentials work". Authentication, administrative rights, command execution, credential extraction, and interactive access must remain separate states.

## Credential protection

Treat passwords, NTLM hashes, Kerberos tickets, AES keys, DPAPI material, and extracted secrets as credentials. Do not paste them into shell history, screenshots, issue trackers, CI logs, or unencrypted evidence. Restrict access to temporary files and output directories. Avoid exporting secrets unless explicitly required and permitted; prefer proving the security condition with minimal sensitive data.

## Relay and credential dumping interpretation

The presence of an Impacket relay or credential-dumping script in the package does not prove that a target is vulnerable or that the operator can use it. Relay feasibility depends on authentication protocols, signing/channel binding, target service protections, network position, and relay destination. Credential extraction depends on the specific data source and privileges. Report the exact prerequisite and observed evidence rather than a generic "relayable" or "dumpable" label.

## APTT policy boundary

The current Impacket registry entry is planned/catalogue metadata with no execution adapter. APTT must not launch these scripts, queue remote execution, extract credentials, or perform relay operations based solely on a KB article or catalog entry. All future actions must pass target binding, Scope/action checks, approvals, audit, and adapter validation.
