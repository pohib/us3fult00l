---
kb_id: aptt.tools.impacket.evidence-integration
title: Impacket evidence, troubleshooting, and APTT integration
category: Tools/Impacket
tags: [impacket, evidence, troubleshooting, provenance, aptt-integration]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Impacket source repository
    publisher: Fortra
    url: https://github.com/fortra/impacket
    source_type: primary-source
    accessed: 2026-12-04
    reliability: high
  - title: Impacket releases
    publisher: Fortra
    url: https://github.com/fortra/impacket/releases
    source_type: primary-release
    accessed: 2026-12-04
    reliability: high
---

# Impacket evidence, troubleshooting, and APTT integration

## Evidence record

For each invocation retain:
- exact script and package version;
- target, resolved address, protocol, and port;
- operator identity and authentication mechanism (redacted);
- action performed and expected effect;
- start/end time, exit status, stdout, stderr;
- files/artifacts created and their hashes;
- source host, DNS/time context, and relevant configuration;
- interpretation, confidence, and limitations.

Preserve raw output unchanged and link normalized observations to source bytes. Never put reusable credentials or extracted secrets into ordinary logs. If sensitive data was collected, apply the engagement's restricted evidence classification and retention controls.

## Troubleshooting by layer

1. **Executable/package:** verify the selected wrapper belongs to the expected Impacket package/version.
2. **Target parsing:** check domain/user/target format against local help; shell metacharacters and special characters can alter parsing.
3. **Name resolution:** verify hostname, DNS suffix, realm, and KDC discovery.
4. **Transport:** verify required TCP ports, routing, firewall behavior, and whether the tool uses SMB, direct RPC, or dynamic RPC.
5. **Negotiation:** inspect SMB dialect, signing, encryption, and protocol compatibility.
6. **Authentication:** distinguish password/hash/ticket validity, account restrictions, clock skew, realm mapping, and SPN correctness.
7. **Authorization:** confirm the exact share, RPC interface, directory object, or administrative operation is permitted.
8. **Operation:** inspect the failing RPC method, remote service state, endpoint controls, and returned error.
9. **Output:** verify whether the tool completed, returned partial results, or failed after making a remote change.

Do not retry a state-changing operation blindly. Determine whether the first attempt created a service, task, file, account change, or other artifact before retrying or cleaning up.

## APTT integration status

APTT currently catalogs Impacket but does not execute its examples or import a native Impacket result format. Any future adapter requires:
- per-script capability manifests rather than one generic Impacket adapter;
- explicit impact classification and argument validation;
- argv-only invocation and secret redaction;
- exact target binding and policy revalidation;
- cancellation, time, output, and artifact limits;
- parser fixtures for success, failure, and partial output;
- regression and fuzz tests for protocol/serialization parsers;
- documented cleanup and side-effect verification.

## Related APTT guidance

- [Active Directory security assessment](../../Endpoint-Security/Active-Directory/AD-SECURITY-ASSESSMENT.md)
- [LDAP signing, TLS, and channel binding](../../Identity-Access-Security/LDAP/LDAP-SIGNING-AND-CHANNEL-BINDING.md)
- [Kerberos security assessment](../../Identity-Access-Security/Kerberos/KERBEROS-SECURITY-ASSESSMENT.md)
- [Evidence collection protocol](../../00-KB-Core/EVIDENCE-COLLECTION.md)
