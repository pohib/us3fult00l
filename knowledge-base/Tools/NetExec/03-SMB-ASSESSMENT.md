---
kb_id: aptt.tools.netexec.smb-assessment
title: NetExec SMB assessment and enumeration
category: Tools/NetExec
tags: [netexec, nxc, smb, windows, shares, signing, enumeration]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: SMB enumeration
    publisher: NetExec project
    url: https://www.netexec.wiki/smb-protocol/enumeration
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: Enumerate shares and access
    publisher: NetExec project
    url: https://www.netexec.wiki/smb-protocol/enumeration/enumerate-shares-and-access
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: SMB authentication
    publisher: NetExec project
    url: https://www.netexec.wiki/smb-protocol/authentication
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# NetExec SMB assessment and enumeration

## Assessment objectives

Use SMB assessment to establish service identity, protocol posture, signing requirements, authentication behavior, visible shares, and the access level of the supplied identity. SMB enumeration is not a single privilege test: each result must be tied to the host, account context, and operation that produced it.

## Initial service validation

Start with low-impact service identification against one in-scope host. Confirm the local NetExec syntax first:

```bash
nxc smb --help
nxc smb 192.0.2.10
```

The reserved documentation address above is illustrative only. Preserve the raw output and timestamp. Correlate NetExec's observation with independent service discovery (for example, an approved Nmap result) and record when the service was reachable.

## Authentication context

The NetExec documentation describes domain and local-account authentication. Record:
- account name and domain/local context;
- authentication method (password, hash, Kerberos, or other supported method);
- whether the account is local or domain-scoped;
- whether the server accepted authentication;
- whether the requested enumeration operation was separately permitted.

Do not infer administrative access from a successful SMB login. If the tool displays a privilege indicator, treat it as a tool-reported inference and validate the actual rights relevant to the assessment question.

## Share enumeration and access

Where the assessment profile permits authenticated read-only enumeration, inspect share names, descriptions, and access outcomes. The share list alone does not establish that files are readable. For each share, distinguish:
- listed/visible;
- tree connection accepted;
- directory listing permitted;
- file read permitted;
- write or modification permitted.

Do not test write access by creating or modifying arbitrary files. If a write-validation action is explicitly required, define a dedicated harmless test artifact, obtain the applicable action approval, document its exact path, and remove it only through a separately recorded cleanup action.

Avoid collecting file contents merely because a share is readable. Prefer metadata and narrowly scoped proof. Sensitive documents, credentials, personal data, and business records should not be copied into evidence unless the assessment rules explicitly require and permit that collection.

## SMB signing and relay-related observations

Record whether signing is required, enabled, or not required according to the actual tool output and corroborating protocol evidence. Do not report “relay vulnerable” solely because signing is not required: relay feasibility depends on authentication protocols, target configuration, network position, protections such as EPA/channel binding where relevant, and the specific relay path.

A signing observation is a configuration fact at a point in time, not proof of exploitation. Capture the host, port, negotiated protocol context, tool version, and raw evidence. Link the observation to the broader AD/SMB assessment.

## Domain and host enumeration

NetExec provides SMB enumeration functions for host/domain information and other protocol-specific objects. Exact switches vary; inspect `nxc smb --help` and the official enumeration page before using an option. Prefer read-only queries and record which identity was used. A failure to enumerate may indicate insufficient permissions, filtering, protocol mismatch, or connectivity problems; it does not prove the object is absent.

## Evidence record

For each host, retain:
- target identity and resolved address;
- TCP port and service identity;
- NetExec version and command profile;
- authentication context (redacted);
- operation and result state;
- timestamp and time zone;
- raw output with secrets removed;
- interpretation, confidence, limitations, and follow-up question.

## Related APTT guidance

Use the Active Directory assessment methodology and the evidence collection protocol to correlate SMB observations with LDAP, Kerberos, host configuration, and identity evidence. NetExec remains command guidance only until an execution adapter and parser are implemented.
