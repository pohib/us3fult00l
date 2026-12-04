---
kb_id: aptt.endpoint.active-directory.security-assessment
title: Active Directory security assessment
category: Endpoint-Security/Active-Directory
tags: [active-directory, windows-server, privileged-access, ldap, kerberos]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Best practices for securing Active Directory
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: AD DS Tier Model for Privileged Access Security
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Active Directory security assessment

## Assessment boundary

Identify the forest, domains, domain controllers, trusts, sites, and the identity context used for collection. Record whether evidence comes from a domain controller, member server, workstation, directory export, or an authenticated read-only query. Do not combine data from different forests or domains without preserving that distinction.

## Core review areas

1. **Privileged identities and groups.** Inventory membership and nested membership for Enterprise Admins, Domain Admins, Administrators, and organization-defined privileged groups. Check standing privilege, stale accounts, service identities in privileged groups, and emergency accounts.
2. **Administrative tiering.** Identify Tier 0 identity-control-plane assets and the accounts/workstations that administer them. Check for higher-tier credentials used on lower-trust endpoints, shared accounts across tiers, and unnecessary Tier 0 systems.
3. **Service accounts and delegation.** Record service owners, interactive logon rights, credential rotation/managed service account use, SPNs, delegation configuration, and dependencies. Treat unusual delegation as a hypothesis requiring context, not proof of compromise.
4. **Domain controllers and recovery.** Review patch level, secure administration, backup/recovery readiness, privileged access paths, monitoring, and exposed management interfaces.
5. **LDAP and authentication transport.** Determine whether clients use LDAP signing, TLS, and channel binding where applicable. Inventory legacy clients before recommending enforcement changes.
6. **Trusts and external paths.** Record trust direction/type, selective authentication, SID filtering context, and the identities or systems that cross trust boundaries.

## Evidence collection

Use read-only directory queries or approved exports. Preserve query, operator identity, time, domain/forest, collection host, module/tool version, and output hash. Useful evidence includes group membership (including nested membership), user/computer account attributes, SPNs, delegation flags, trust objects, GPO settings, LDAP diagnostic events, and domain-controller security configuration.

Example read-only PowerShell discovery (requires the ActiveDirectory module and appropriate directory read access):

```powershell
Get-ADDomain
Get-ADForest
Get-ADGroupMember -Identity "Domain Admins" -Recursive
Get-ADTrust -Filter *
```

These commands are inventory examples, not a complete assessment and not a substitute for reviewing nested privileges, effective rights, or business ownership.

## Interpretation

Separate configured privilege from effective privilege and actual use. Nested group membership, delegated rights, ACLs on directory objects, GPO permissions, and control of systems that manage domain controllers can create paths not visible in a simple group listing. Validate findings against the actual forest/domain and current change-management context.

## Operational constraints

Do not modify group membership, delegation, trust, LDAP policy, GPOs, or domain-controller settings during evidence collection. Hardening changes can break legacy applications and must be planned separately. For LDAP signing/channel-binding enforcement, first inventory clients and review audit events.

## APTT integration

Reference and command-guidance material only. No AD adapter is implied by this article. Planner recommendations must state the required identity context and expected read-only evidence, and must not claim domain compromise or privilege escalation solely from a configuration indicator.
