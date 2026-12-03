---
name: active-directory-assessment
description: Guide authorized Active Directory security reviews covering identity, Kerberos, delegation, ACLs, trusts, and defensive evidence.
---

# Active Directory Assessment

Use this skill to plan and interpret authorized AD assessments. It provides methodology and command examples for the user to run; it does not connect to a domain, execute tools, or modify directory objects.

## When to Use
Use for AD, domain controller, Kerberos, LDAP, GPO, trust, delegation, privileged group, or BloodHound questions.

## Prerequisites
- Explicitly authorized domain and assessment scope.
- Domain name and permitted test host.
- Clarify whether the user has unauthenticated, standard-domain, or privileged credentials. Never ask them to paste passwords or tickets.

## How to Run
Start with read-only discovery. Separate facts observed from hypotheses. Prefer built-in Windows tools and established assessment utilities. State whether a command is intended for Windows PowerShell, CMD, or Kali.

## Procedure
1. Establish domain, forest, DCs, DNS, trust boundaries, and excluded systems.
2. Enumerate users, groups, computers, privileged memberships, GPO links, SPNs, and delegation settings using read-only queries.
3. Review Kerberos configuration, pre-authentication settings, service-account hygiene, encryption policy, and delegation exposure.
4. Review ACLs on sensitive objects and administrative groups; explain the specific right and object it affects.
5. Review trusts, SID filtering, tiering, privileged workstation use, and domain controller exposure.
6. If BloodHound data is supplied, interpret graph paths and validate each edge against source evidence.
7. For suspected weaknesses, propose low-impact validation and defensive remediation.

## Quick Reference
- Windows: whoami /all, nltest /dsgetdc:<domain>, Get-ADDomain, Get-ADForest, Get-ADGroupMember.
- Kali: Nmap for explicitly scoped DC service discovery; LDAP/Kerberos enumeration only within authorized scope.
- BloodHound: treat collected graph edges as leads; validate permissions and current state.

## Pitfalls
- A SPN is not automatically a vulnerability.
- A path in BloodHound is not proof of practical exploitability.
- Do not infer password weakness from account names or SPN presence.
- Avoid password spraying, destructive ACL changes, persistence, or unauthorized ticket operations.

## Verification
For every finding, identify the exact AD object, effective permission or configuration, evidence source, affected principals, impact, and remediation. Recheck after the change.
