---
kb_id: aptt.identity.ldap.signing-channel-binding
title: LDAP signing, TLS, and channel-binding assessment
category: Identity-Access-Security/LDAP
tags: [ldap, active-directory, tls, channel-binding, ntlm-relay]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: LDAP Channel Binding in Active Directory
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: How to enable LDAP signing
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# LDAP signing, TLS, and channel-binding assessment

## Security properties are different

- **LDAP signing** provides message integrity/authenticity for supported SASL sessions. It does not encrypt LDAP payloads.
- **SASL sealing** adds confidentiality and integrity to the SASL session.
- **TLS** protects the transport and server identity when certificates and validation are correct. It may be used through LDAPS or StartTLS.
- **Channel Binding Tokens (CBT)** bind applicable TLS+SASL authentication to the TLS session and help prevent credential-relay scenarios.

Do not report these controls as interchangeable. LDAP simple bind over cleartext transport exposes credentials; TLS protects the transport, while signing and CBT address different session properties.

## Assessment workflow

1. Identify domain controllers, LDAP listeners, client populations, and whether connections use port 389, StartTLS, or LDAPS.
2. Review domain-controller policy and registry-backed settings for LDAP signing and channel binding. Record Windows Server version, patch level, and effective policy.
3. Review Directory Service events for unsigned LDAP bind activity and channel-binding audit outcomes.
4. Correlate events with client host, account, application owner, and connection type. Build a compatibility inventory before enforcement changes.
5. Verify representative clients use the expected transport and authentication mechanism. Do not assume port 636 alone proves correct certificate validation or CBT.
6. Document unsupported/legacy clients, exceptions, and the operational impact of enforcement.

## Useful event evidence

Microsoft documents LDAP signing-related events including 2886 (server reminder), 2887 (summary of unsigned binds), 2888 (summary when unsigned binds are rejected), and 2889 (detailed client information when diagnostic logging is configured). Channel-binding audit events include 3039 and, in supported configurations/versions, 3074 and 3075. Confirm event applicability against the exact Windows Server release, update level, diagnostic settings, and policy.

## Interpretation

- Port 389 does not prove cleartext authentication; StartTLS and SASL protections may be used.
- Port 636 does not prove clients validate certificates or use channel binding.
- LDAP signing does not itself prevent every NTLM relay scenario.
- CBT applies to TLS+SASL sessions; it is not a generic control for all LDAP bind types.
- Defaults and audit behavior vary by Windows Server version and update history. Do not assume one default across a mixed domain-controller fleet.

## Change safety

Do not enable enforcement during a read-only assessment. First identify incompatible clients, monitor audit events, coordinate owners, and plan staged rollout with rollback. A finding should distinguish observed unsigned binds from a policy that merely permits them.

## APTT integration

Reference and command-guidance material only. Planner may request policy exports and event evidence, but no domain-controller configuration changes are generated as automatic remediation.
