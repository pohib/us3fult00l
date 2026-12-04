---
kb_id: aptt.endpoint.active-directory.security-assessment
title: Active Directory security assessment methodology
category: Endpoint-Security/Active-Directory
tags: [active-directory, windows, kerberos, ldap, acl, gpo, delegation, pentest]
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
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
  - title: Best Practices and Hardening — Active Directory Tier Model
    publisher: Microsoft
    url: https://microsoft.github.io/ActiveDirectoryTierModel/best-practices/
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
  - title: LDAP signing for Active Directory Domain Services
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server
    accessed: 2026-12-04
    source_type: primary-documentation
    reliability: high
---

# Active Directory security assessment methodology

## Purpose and assessment boundary

This article describes a repeatable, evidence-led review of an on-premises Active Directory Domain Services (AD DS) environment. It covers domain and forest structure, identity inventory, privileged access, authentication, delegation, Group Policy, directory ACLs, domain-controller exposure, and monitoring.

An AD assessment is not equivalent to running one enumeration tool. Results must be correlated across directory objects, effective permissions, host configuration, authentication policy, and operational context. A finding should identify the affected object or control, the evidence proving the condition, the path by which it affects security, and the limitations of the observation.

APTT knowledge is guidance, not an execution permission. Every proposed action remains subject to the Engagement's target context, Scope mode, Action/Impact Policy, configured approvals, and audit controls. APTT currently treats these procedures as reference and command guidance unless a specific executable adapter is registered and enabled.

## Learning objectives and core concepts

- **Forest, domain, and trust:** forest is the security boundary for schema/configuration and global catalog; domains partition directory administration and policy. Trust relationships define authentication paths and must be inventoried in both directions.
- **Domain controllers (DCs):** hosts running AD DS replicate directory data and provide authentication/directory services. Record DC identity, OS/build, site, roles, reachable protocols, patch state, and management exposure.
- **Security principals:** users, computers, groups, managed service accounts, and service identities. Their effective rights derive from direct and nested group membership, SID history, delegated ACLs, and token construction.
- **Privileged groups and control paths:** membership in Domain Admins, Enterprise Admins, Administrators, Schema Admins, Account Operators, Server Operators, Backup Operators, and delegated custom groups can grant materially different capabilities. Do not equate group names with effective privilege without resolving nested membership and ACLs.
- **SPNs and Kerberos:** service principal names associate services with accounts. Service-account password quality, encryption types, delegation settings, and ticket exposure affect Kerberos risk.
- **Directory ACLs:** object-level and property-level ACEs can permit password resets, group membership changes, replication rights, ownership changes, or control over privileged objects. Review effective rights and inheritance, not just displayed group membership.
- **GPO and SYSVOL:** Group Policy links, precedence, filtering, delegation, startup/logon scripts, and SYSVOL content can influence many hosts and identities.
- **Tiering and PAWs:** privileged credentials should be isolated by administrative tier and used from appropriately secured privileged access workstations. Tiering is a containment model, not a substitute for patching, monitoring, and least privilege.

## Preconditions and collection profiles

Choose the least-privileged collection profile that answers the assessment question:

1. **Unauthenticated external view:** DNS, reachable DC services, TLS certificates, and protocol exposure. It cannot establish internal directory membership or effective permissions.
2. **Authenticated standard-domain-user view:** domain/forest metadata, permitted LDAP objects, group membership visible to the principal, policy-readable data, and selected host/service observations.
3. **Delegated or administrative review:** effective ACLs, sensitive GPO settings, DC security configuration, audit policy, replication configuration, and privileged group governance. Record the exact identity and rights used.
4. **Host-local review:** local group membership, services, patch/build, credential protection settings, endpoint controls, and event forwarding on each in-scope host.

Record domain/forest names, DCs, time source, account used, privileges, collection host, tool versions, time window, and visibility restrictions. Synchronize clocks before correlating Kerberos and event evidence. Do not place reusable passwords, hashes, tickets, or private keys in command history, reports, or unredacted evidence.

## Assessment workflow

### 1. Discover the directory topology

Identify domain names, forest root, DCs, global catalog roles, sites/subnets, trusts, DNS zones, and reachable AD-related services. Distinguish a confirmed DC from a host inferred to be one from a single open port.

Example low-impact discovery commands (replace placeholders and stay within the engagement boundary):

```bash
nslookup -type=SRV _ldap._tcp.dc._msdcs.example.test
nslookup -type=SRV _kerberos._tcp.example.test
nmap -Pn -sT -sV -p 53,88,135,139,389,445,464,636,3268,3269 dc01.example.test
```

A port scan only proves a service response at the observation time. It does not prove that the host is a DC, that a protocol is safely configured, or that a vulnerability is exploitable. Validate service identity using DNS SRV records, LDAP RootDSE, certificates, and authenticated host inventory where available.

### 2. Collect domain and forest metadata

Use approved directory query tooling such as RSAT ActiveDirectory PowerShell cmdlets or LDAP search. Examples:

```powershell
Get-ADForest
Get-ADDomain
Get-ADDomainController -Filter *
Get-ADTrust -Filter *
Get-ADDefaultDomainPasswordPolicy
Get-ADFineGrainedPasswordPolicy -Filter *
```

Capture object counts, domain functional level, forest functional level, trust direction/type/transitivity, sites, replication topology, and policy settings. Treat command failures as visibility gaps, not evidence that the object or relationship does not exist.

### 3. Review privileged identities and group governance

Inventory privileged built-in and custom groups, direct and nested membership, stale accounts, service identities, break-glass accounts, and privileged workstation use. For each principal record enabled/disabled state, last logon evidence (with replication caveats), password-change metadata, delegation flags, SPNs, owner, and business purpose.

Look for:
- standing membership where time-bound elevation is feasible;
- ordinary user accounts used for administration;
- privileged accounts used on lower-trust workstations;
- unmanaged service accounts with SPNs or excessive rights;
- stale privileged users/computers and orphaned group ownership;
- broad group membership delegated to unreviewed operators;
- missing MFA or compensating controls at remote administrative entry points.

Do not flag an account solely because its lastLogonTimestamp is old: it is replicated with delay and is not an exact last-use timestamp. Correlate with DC security logs, identity governance records, and owner confirmation.

### 4. Analyze Kerberos and delegation configuration

Review SPN-bearing accounts, supported encryption types, password management, unconstrained/constrained/resource-based constrained delegation, protocol transition, and privileged accounts marked as sensitive or non-delegable.

Prioritize:
- service accounts with weak or non-rotating passwords;
- unnecessary unconstrained delegation;
- delegation targets that include high-value systems;
- privileged identities that can be delegated;
- RC4 or DES where modern supported encryption is available;
- stale SPNs and duplicate SPN registrations.

A configured delegation attribute is a risk condition, not proof that an attacker can obtain a usable ticket or reach a target. Validate account rights, service reachability, ticket conditions, and actual security boundary. Do not request or export tickets unless the assessment plan explicitly permits the relevant credential-handling operation.

### 5. Review directory ACLs and replication rights

Inspect effective permissions on domain, OU, privileged groups, users, computers, GPOs, and service objects. High-impact rights include GenericAll/GenericWrite, WriteDACL, WriteOwner, validated writes, password-reset rights, membership modification, and directory replication extended rights.

For each suspicious ACE record:
- trustee SID and resolved principal;
- trustee's nested group memberships;
- target object DN, class, owner, and inheritance state;
- exact access mask/object GUID/property set;
- whether the ACE is inherited, inherited from where, and whether inheritance is blocked;
- whether the right is effective for the assessed principal;
- resulting capability and affected security boundary.

Replication rights such as Replicating Directory Changes and Replicating Directory Changes All require careful distinction between a single permission and the complete effective set needed for a particular replication operation. Do not infer credential-dump capability from one ACE alone.

### 6. Review Group Policy and SYSVOL

Inventory GPO links, link order, enforced/blocked inheritance, security/WMI filtering, delegation, modification rights, and SYSVOL scripts. Inspect settings that affect:
- local administrators and privileged logon rights;
- password and account lockout policy;
- Windows Defender, firewall, attack-surface reduction, and endpoint protection;
- SMB/NTLM/LDAP/Kerberos hardening;
- PowerShell logging and script execution;
- credential protections and remote management;
- audit policy and event forwarding.

A GPO existing in AD does not prove it applies to a host. Determine link, inheritance, filtering, replication health, and resultant policy on representative systems. Preserve GPO backup/export metadata and avoid modifying production policy during an assessment unless a separately approved change is planned.

### 7. Assess domain-controller and member-server posture

For each in-scope DC and critical member server, review supported OS/build, security updates, exposed management services, SMB configuration, LDAP signing/channel binding, NTLM policy, Kerberos encryption, Print Spooler exposure, local admin model, Defender/EDR, firewall, and backup/recovery controls.

Prioritize known exploited and critical vulnerabilities using vendor advisories and asset-specific applicability. A missing version banner is not proof of an unpatched system; Windows cumulative updates and backports make simple version matching unreliable.

### 8. Review monitoring and response readiness

Confirm advanced audit policy, PowerShell logging, relevant AD DS diagnostic logs, DC Security event collection, time synchronization, retention, alert ownership, and SIEM ingestion. Validate that events are arriving from every DC and that monitoring detects changes to privileged groups, GPOs, trusts, directory ACLs, service-account SPNs, and authentication policy.

A configured audit policy is not proof that logs reach the central platform. Capture source host, event channel, event identifiers, forwarding status, timestamp, and a sample event with sensitive fields redacted.

## Evidence and interpretation

Every observation should include:
- engagement and asset identifiers;
- domain/forest and object DN or host identity;
- collection principal and privilege level;
- command/query, tool version, timestamp, and source;
- raw output or immutable artifact hash;
- normalized observation and confidence;
- visibility limitations and corroborating evidence.

Classify conclusions as **observed**, **inferred**, **validated**, or **not assessed**. Examples:
- "User is a direct member of Domain Admins" is observed from directory membership.
- "User has effective control over the domain" requires nested groups, ACLs, delegation, and applicable restrictions to be resolved.
- "DC is vulnerable to relay" requires configuration and protocol evidence; port 389/636 exposure alone is insufficient.
- "No risky ACLs found" is valid only when the collection identity had sufficient read visibility over all relevant objects and ACEs.

## Common false positives and blind spots

- Replication delay can make group membership and policy results differ between DCs.
- lastLogonTimestamp is approximate; lastLogon is per-DC and requires querying all DCs for accurate last logon.
- A disabled account may still own service objects, SPNs, or ACL entries.
- A GPO can exist but not apply due to filtering, link state, precedence, or replication.
- A privileged group may have nested membership or delegated ACL paths not visible in a simple membership report.
- A single missing LDAP signing or CBT observation may reflect client compatibility or incomplete telemetry; validate server policy and actual bind types.
- Tool graph paths are hypotheses until every edge is supported by effective permissions and reachable conditions.

## Risk and reporting

Rate findings based on privilege gained, affected tier, reachable path, preconditions, blast radius, persistence of the condition, and compensating controls. Separate configuration weaknesses from demonstrated access transitions. Do not claim domain compromise from a theoretical ACL path.

Recommended finding fields: affected principal/object, exact ACE or policy, evidence source, effective capability, required starting identity, affected systems, attack-path prerequisites, confidence, impact, remediation owner, and retest criteria.

## Remediation themes

- enforce least privilege and tier-aware privileged access;
- remove stale/excessive group membership and broad delegated ACLs;
- migrate service accounts to gMSA/dMSA where appropriate;
- reduce unnecessary delegation and legacy authentication;
- harden LDAP, SMB, Kerberos, and NTLM using staged compatibility assessment;
- secure GPO/SYSVOL modification rights and monitor changes;
- patch DCs and critical member servers;
- isolate administrative workstations and management networks;
- centralize and test DC audit telemetry;
- document and periodically test recovery of AD-integrated services.

## APTT integration and current maturity

APTT should normalize directory objects, principals, group relationships, trusts, GPOs, services, ACL observations, and host posture as separate evidence types. The deterministic Planner can propose follow-up questions only when a specific evidence gap exists—for example, resolving nested membership after observing a privileged group, or validating effective ACL rights after an interesting ACE is imported.

The current APTT knowledge article is **reference guidance**. It does not imply a native AD collector, BloodHound/SharpHound adapter, credential collection capability, or remote execution support. Tool registry maturity and adapter readiness must be checked independently. APTT must preserve collection identity, source artifact, timestamps, and visibility gaps in reports.

## Related material

- [LDAP signing, TLS, and channel-binding assessment](../../Identity-Access-Security/LDAP/LDAP-SIGNING-AND-CHANNEL-BINDING.md)
- [Nmap NSE guidance](../../Tools/Nmap/05-NSE-Scripts.md)
- [Evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
- [Command generation](../../00-KB-Core/COMMAND-GENERATION.md)
