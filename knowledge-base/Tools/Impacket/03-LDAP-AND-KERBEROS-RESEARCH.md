---
kb_id: aptt.tools.impacket.ldap-kerberos
title: Impacket LDAP and Kerberos research
category: Tools/Impacket
tags: [impacket, ldap, kerberos, ntlm, active-directory, identity]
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
  - title: Impacket source repository
    publisher: Fortra
    url: https://github.com/fortra/impacket
    source_type: primary-source
    accessed: 2026-12-04
    reliability: high
  - title: MITRE ATT&CK — Impacket
    publisher: MITRE
    url: https://attack.mitre.org/software/S0357/
    source_type: primary-reference
    accessed: 2026-12-04
    reliability: high
---

# Impacket LDAP and Kerberos research

## LDAP

Impacket provides LDAP protocol support used by several directory-oriented examples. LDAP collection must be interpreted in the context of the bind identity, naming context, query filter, returned attributes, server ACLs, transport protection, and paging/referral behavior.

A successful bind proves only that the server accepted the authentication for that connection. It does not establish write permissions, domain-admin privileges, or remote execution. Capture the query purpose, domain controller, base DN, account context (redacted), and result limitations.

## Kerberos

Impacket includes Kerberos protocol and ticket-handling components. Assessment workflows may inspect service principal names, authentication configuration, ticket formats, delegation, and encryption types. Distinguish:
- account/SPN discovery;
- service ticket request;
- ticket material export;
- offline password-strength analysis;
- ticket use/impersonation;
- actual access to a service.

These are different actions with different prerequisites and risk. A ticket or hash-like artifact is sensitive credential material and must be protected as such.

## Time, DNS, and realm context

Kerberos failures commonly involve clock skew, incorrect realm/domain mapping, DNS service discovery, SPN mismatch, encryption compatibility, or invalid/expired ticket context. Record the client clock, KDC identity, realm, target service principal, and cache/environment settings relevant to the operation. Do not solve a Kerberos issue by broadly disabling authentication protections.

## Directory and identity correlation

Correlate Impacket observations with the APTT Active Directory, LDAP, and Kerberos assessment articles. Verify effective rights, group nesting, delegation, SPN ownership, and object ACLs before reporting a privilege path. A tool output line is not a substitute for confirming the underlying directory object and the permission semantics.
