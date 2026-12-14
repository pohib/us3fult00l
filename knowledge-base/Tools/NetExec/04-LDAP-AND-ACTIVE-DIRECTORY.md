---
kb_id: aptt.tools.netexec.ldap-active-directory
title: NetExec LDAP and Active Directory enumeration
category: Tools/NetExec
tags: [netexec, nxc, ldap, active-directory, users, groups, domain]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Enumerate domain users
    publisher: NetExec project
    url: https://www.netexec.wiki/ldap-protocol/enumerate-users
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: Enumerate domain groups
    publisher: NetExec project
    url: https://www.netexec.wiki/ldap-protocol/enumerate-group-members
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: LDAP authentication
    publisher: NetExec project
    url: https://www.netexec.wiki/ldap-protocol/authentication
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: Active Directory security assessment best practices
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# NetExec LDAP and Active Directory enumeration

## Purpose and visibility

LDAP collection can reveal directory objects and relationships that are not visible through unauthenticated network discovery. The result is constrained by the bind identity, directory ACLs, domain configuration, referrals, and the exact search operation. Record the account and permissions used for every collection.

## Establish the directory endpoint

Identify the domain controller using approved DNS SRV discovery and corroborate it with service evidence. Confirm the correct LDAP/LDAPS endpoint, port, domain naming context, and certificate behavior. Avoid assuming that the first host responding on an LDAP port is the authoritative DC.

Before using NetExec, inspect local syntax:

```bash
nxc ldap --help
```

## User and group enumeration

The project documents LDAP user enumeration using the `--users` option and an export option, as well as an `--active-users` query. The exact option set must be checked against the installed version.

Illustrative command shapes:

```bash
nxc ldap 192.0.2.10 -u <ACCOUNT> -p <SECRET> --users
nxc ldap 192.0.2.10 -u <ACCOUNT> -p <SECRET> --active-users
```

These examples use placeholders and a reserved documentation address. Do not paste a real secret into a shared terminal transcript, shell history, or support bundle. Follow the credential-handling chapter and confirm the installed build's supported secure input mechanism before running an authenticated query.

For group enumeration, inspect the current LDAP help and the official group-enumeration guide. Preserve the distinction between:
- group object discovery;
- direct membership;
- nested membership;
- effective rights derived from group membership and ACLs;
- privileged capability confirmed on a target system.

A list of members is not by itself proof that a user can administer a host or control a domain object.

## Authentication and domain context

A successful LDAP bind proves only that the server accepted the authentication context for that connection. It does not prove broad directory read permissions, write permissions, domain-admin status, or remote execution. Capture the naming context, bind identity (redacted), transport protection, signing/channel-binding context where relevant, and query scope.

If a workflow causes additional SMB connections for domain discovery, understand that side effect before interpreting the result. The NetExec LDAP documentation describes a `--no-smb` option for suppressing an initial SMB connection in relevant builds; verify its presence and behavior in local help.

## Correlation with AD evidence

Correlate LDAP results with:
- forest/domain topology and trust relationships;
- privileged group membership and nested groups;
- service principal names and managed service accounts;
- Kerberos delegation and encryption policy;
- directory ACLs and replication rights;
- GPO links, SYSVOL permissions, and domain-controller posture.

Use the APTT Active Directory and Kerberos assessment articles for interpretation. Do not infer a misconfiguration from an isolated attribute without checking its effective behavior and operational context.

## Safe collection and reporting

Prefer narrowly scoped, read-only LDAP queries. Record query intent, filters/attributes where available, result counts, truncation/paging behavior, and permission errors. Minimize personal data collection and redact unnecessary attributes. Treat incomplete results as coverage limitations, not proof of absence.

NetExec LDAP commands in this article are operator guidance, not APTT execution profiles.
