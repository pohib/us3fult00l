---
kb_id: aptt.identity.kerberos.security-assessment
title: Kerberos authentication and delegation security assessment
category: Identity-Access-Security/Kerberos
tags: [kerberos, active-directory, tickets, spn, delegation, authentication]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Kerberos authentication overview in Windows Server
    publisher: Microsoft
    url: https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Kerberos authentication troubleshooting guidance
    publisher: Microsoft
    url: https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/kerberos-authentication-troubleshooting-guidance
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Kerberos authentication and delegation security assessment

## Scope and protocol context
Assess Kerberos V5 use across clients, services, and domain controllers. Record domain/forest, DCs, service identities, SPNs, operating-system versions, encryption policy, time synchronization, and collection context. Kerberos authentication involves a client, a service, and a trusted KDC; Windows domain KDC services are hosted on domain controllers.

## Identity and service inventory
- Inventory user/computer/service accounts and SPNs; identify duplicate, stale, unexpected, or unowned SPNs.
- Map services to service accounts, hosts, owners, and required delegation paths.
- Review privileged accounts, service-account password management, managed service accounts, and interactive logon restrictions.
- Identify trust boundaries and cross-domain/forest authentication paths.

## Ticket and encryption posture
Review supported encryption types and legacy compatibility requirements. Identify weak or deprecated cryptographic settings in the context of actual client/service negotiation and domain policy. Do not infer use of a weak type from a policy setting alone. Review ticket lifetimes, renewal, clock synchronization, KDC availability, and relevant audit events.

## Delegation review
Inventory unconstrained, constrained, and resource-based constrained delegation. For each configuration record the principal, target services, allowed delegation scope, ownership, business requirement, and whether sensitive accounts can reach the delegating service. Treat delegation as a trust relationship; verify the exact path and impact before reporting a privilege escalation hypothesis.

## Assessment workflow
1. Establish domain and forest context, identify DCs and time sources.
2. Collect SPN inventory, service-account attributes, delegation settings, trust relationships, and relevant policy.
3. Review Kerberos encryption configuration and supported client/service behavior.
4. Correlate authentication events on clients, target services, and DCs.
5. Investigate anomalous ticket requests, service-account use, delegation paths, and authentication failures.
6. Validate hypotheses using read-only queries and controlled test identities; do not request or export user ticket caches or secrets unnecessarily.
7. Document business-required exceptions and compensating controls.

## Evidence and interpretation
Preserve sanitized directory attributes, SPN mappings, delegation configuration, policy exports, event IDs, timestamps, host identities, and collection commands. Duplicate SPNs and unusual ticket patterns are indicators requiring context, not proof of compromise. Authentication failures may be caused by clock skew, stale SPNs, DNS, service configuration, or patch differences.

## APTT integration and maturity
APTT can link imported directory and event evidence to AD/LDAP findings and identity relationships. This article does not imply a native Kerberos ticket manipulation or domain enumeration adapter.
