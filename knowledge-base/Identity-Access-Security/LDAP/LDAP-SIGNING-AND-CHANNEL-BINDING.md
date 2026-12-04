---
kb_id: aptt.identity.ldap.signing-channel-binding
title: LDAP signing, TLS, and channel-binding security assessment
category: Identity-Access-Security/LDAP
tags: [ldap, active-directory, ldaps, starttls, signing, channel-binding, ntlm-relay]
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
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
  - title: How to enable LDAP signing
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
  - title: Configure LDAP signing by using Group Policy
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/windows-server/identity/manage-ldap-signing-group-policy
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
  - title: KB4520412 — LDAP channel binding and signing requirements
    publisher: Microsoft Support
    url: https://support.microsoft.com/en-us/servicing/os/windows/2020/02/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
---

# LDAP signing, TLS, and channel-binding security assessment

## Purpose

This article provides a practical method for assessing LDAP transport and authentication protections, especially for Microsoft Active Directory Domain Services. It distinguishes LDAP signing, SASL sealing, TLS (LDAPS/StartTLS), and channel binding (CBT). These controls address different threats and are not interchangeable.

The main assessment goals are to identify cleartext simple binds, unsigned SASL binds, missing TLS, missing channel binding where required, weak certificate validation, legacy client dependencies, and gaps in monitoring. A finding must be based on the actual bind type and server/client policy—not merely on whether TCP/389 or TCP/636 is open.

## Protocol and security model

- **LDAP simple bind:** name/password authentication at the LDAP layer. Without TLS, credentials are exposed to network observation. TLS protects the transport, but simple bind does not use SASL signing or channel binding.
- **SASL bind:** authentication through a SASL mechanism such as Kerberos or NTLM. LDAP signing protects message integrity for applicable non-TLS SASL sessions. SASL sealing additionally provides confidentiality.
- **LDAP signing:** integrity protection for LDAP messages. It helps prevent tampering and replay in applicable non-TLS SASL sessions; it does not encrypt traffic and should not be described as a general NTLM relay defense.
- **TLS:** protects confidentiality and integrity of the transport and authenticates the server certificate when clients validate it. It may be used through LDAPS (commonly TCP/636) or StartTLS on TCP/389.
- **Channel binding (CBT):** binds a SASL authentication exchange over TLS to the specific TLS channel. It helps prevent relaying authentication to a different TLS session. It applies to TLS + SASL scenarios, not simple binds.
- **EPA:** Extended Protection for Authentication includes channel binding and service binding concepts. Service-specific support and TLS termination topology matter.

## Preconditions and safe collection

Record the LDAP server/DC, Windows Server version and patch level, client OS/application, authentication mechanism, bind type, TLS termination point, certificate chain, and the exact policy values. A successful TLS handshake alone does not reveal the bind mechanism or whether signing/CBT was used.

Use a test account and a designated in-scope DC. Prefer read-only checks and server-side auditing. Do not capture production credentials or relay authentication. Avoid forcing policy changes during assessment; changes can break legacy clients and require change control.

## Assessment procedure

### 1. Identify LDAP endpoints and TLS posture

```bash
nmap -Pn -sT -sV -p 389,636,3268,3269 dc01.example.test
openssl s_client -connect dc01.example.test:636 -servername dc01.example.test -showcerts
```

For StartTLS:
```bash
openssl s_client -starttls ldap -connect dc01.example.test:389 -servername dc01.example.test -showcerts
```

Check certificate subject/SAN, issuer, validity, chain, key usage, signature algorithm, and hostname match. Verify with the same trust store and validation behavior used by real clients. A certificate presented by the server is not necessarily trusted by clients.

### 2. Distinguish bind types

Use approved LDAP client diagnostics or application logs to establish whether clients use simple bind or SASL, and whether SASL uses Kerberos or NTLM. Inventory clients by application, owner, source host, target DC, bind type, and TLS usage.

A packet capture may identify LDAP operation and transport characteristics, but encrypted TLS traffic does not expose the inner bind exchange. Use DC diagnostic events and application telemetry to close this gap. Never infer "signing disabled" from an encrypted LDAPS session: TLS and LDAP signing apply to different layers.

### 3. Review LDAP signing policy

On domain controllers, review the policy **Domain controller: LDAP server signing requirements** and the corresponding registry policy state. On clients, review **Network security: LDAP client signing requirements**. Use Group Policy Resultant Set of Policy or policy reports to confirm effective policy, not only local registry values.

Microsoft documents the server policy behavior as rejecting SASL LDAP binds that do not request signing and rejecting simple binds performed over cleartext connections when signing requirements are enforced. Validate the exact behavior for the Windows Server build and update level in scope.

Example read-only policy inspection:
```powershell
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -Name LDAPServerIntegrity -ErrorAction SilentlyContinue
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' -Name LDAPClientIntegrity -ErrorAction SilentlyContinue
```

Treat registry values as supporting evidence only; policy precedence, OS version, update state, and effective configuration must be checked.

### 4. Review channel-binding policy

Review **Domain controller: LDAP server channel binding token requirements** and its effective value. Microsoft documents values:
- **0 — Never:** no CBT validation.
- **1 — When supported:** validate CBT when clients provide it; clients that do not support CBT may still connect, with auditing.
- **2 — Always:** require valid CBT for applicable TLS + SASL sessions.

Defaults and audit behavior vary by Windows Server version and servicing level. In particular, do not copy a default from one server release to another. Confirm the current Microsoft documentation for the exact build and updates. Audit compatibility before enforcing stricter policy.

Channel binding applies to TLS-protected SASL sessions. It does not protect simple binds, and LDAP signing does not replace CBT for TLS + SASL relay resistance.

### 5. Inspect audit evidence and client compatibility

Review Directory Service logs and relevant LDAP interface events on every DC. Correlate event timestamp, DC, client address, bind type, account, application, and policy state. Confirm events are forwarded to the SIEM and retained.

Build a compatibility matrix:
| Client/application | Bind mechanism | TLS | Signing | CBT | Owner / remediation |
|---|---|---|---|---|---|
| Application A | SASL/Kerberos | LDAPS | supported | supported | app team |
| Legacy app B | simple bind | none | n/a | n/a | migration required |

The values above are illustrative only; populate the table from observed evidence. A lack of audit events may indicate missing diagnostic configuration or incomplete log collection, not necessarily compliant clients.

### 6. Validate without breaking production

Perform validation in a test OU/domain or maintenance window. Start with audit/compatibility mode, update clients to use supported signing and TLS, then enforce requirements in a staged rollout. Confirm that legitimate clients continue to bind and that DC logs show the expected policy outcomes.

Do not test relay by capturing or forwarding live user authentication. For security validation, use documented configuration evidence, vendor-supported audit events, controlled test identities, and non-production lab scenarios.

## Interpretation and common mistakes

- TCP/389 open does not prove unsigned LDAP or cleartext credentials.
- TCP/636 open does not prove that all clients use LDAPS or validate certificates.
- TLS alone does not prevent NTLM relay if the authentication is not bound to the TLS session.
- LDAP signing protects integrity; it does not encrypt a session.
- LDAP signing is not a substitute for CBT on TLS + SASL sessions.
- CBT is not used for simple binds; simple binds require TLS for transport protection.
- A successful bind does not prove that required signing/CBT was negotiated.
- Policy configured in a GPO may not apply due to link, filtering, precedence, replication, or DC-specific differences.
- A missing event does not prove no vulnerable client exists unless audit coverage and log forwarding are verified.

## Evidence and reporting

Capture:
- DC hostname, IP, OS/build, update level, and domain;
- effective server/client policy and source GPO;
- observed client inventory, bind mechanism, TLS usage, and application owner;
- TLS certificate chain and validation results;
- relevant Directory Service event samples and forwarding status;
- test account and test time (never the password);
- collection limitations and unobserved clients.

Report each condition separately: cleartext simple bind, unsigned SASL bind, missing TLS/certificate validation, missing CBT, and incomplete auditing. Explain which protocol/session type is affected and the resulting security property lost. Avoid a single generic "LDAP insecure" finding.

## Remediation

- Require LDAP signing for supported SASL sessions after identifying and upgrading incompatible clients.
- Require TLS for simple binds and validate certificates correctly.
- Prefer SASL with Kerberos over TLS and enforce CBT where supported and compatible.
- Use Microsoft audit guidance to identify unsigned clients before enforcement.
- Review LDAP client libraries, application connection strings, load balancers, and TLS termination behavior.
- Centralize Directory Service logs and alert on policy violations and unexpected bind patterns.
- Re-test all client classes after changes and preserve compatibility evidence.

## APTT integration and current maturity

APTT should represent each LDAP endpoint, certificate, bind observation, effective policy, client/application, and audit event as separate evidence. The deterministic Planner may request missing client inventory after finding a DC with LDAP exposed, or request policy evidence when TLS is present but CBT behavior is unknown. It must not infer a relay vulnerability from port exposure alone.

This article is **reference guidance**. It does not claim that APTT currently executes LDAP policy collection or an LDAP relay test. Tool capability registry and adapter readiness remain authoritative for executable actions. Store the policy version, server build, source artifact hash, and assessment timestamp with each observation.

## Related material

- [Active Directory security assessment](../../Endpoint-Security/Active-Directory/AD-SECURITY-ASSESSMENT.md)
- [Nmap service and version detection](../../Tools/Nmap/03-Service-Version-Detection.md)
- [Evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
