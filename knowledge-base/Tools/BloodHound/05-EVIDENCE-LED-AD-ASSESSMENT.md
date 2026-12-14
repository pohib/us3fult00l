---
kb_id: aptt.tools.bloodhound.ad-assessment
title: Evidence-led Active Directory assessment with BloodHound
category: Tools/BloodHound
tags: [bloodhound, active-directory, methodology, evidence, assessment]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: BloodHound Community Edition quickstart
    publisher: SpecterOps
    url: https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart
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

# Evidence-led Active Directory assessment with BloodHound

## Assessment workflow

1. **Define the question.** Examples include privileged group exposure, delegated control paths, stale administrative sessions, excessive local administration, trust relationships, or certificate-services risk.
2. **Confirm coverage.** Record forest/domain boundaries, domain controllers, source host, collection methods, endpoint reachability, and permissions.
3. **Collect the minimum useful dataset.** Prefer targeted collection methods; broaden only when a specific unanswered question requires additional evidence.
4. **Ingest and validate.** Preserve original collector output, verify server processing, and inspect expected entity/relationship coverage.
5. **Generate candidate paths.** Use current BloodHound analysis/query capabilities and record the data snapshot used.
6. **Validate prerequisites.** Correlate with LDAP, host-local configuration, GPO, Kerberos, certificate services, and current session evidence.
7. **Assess impact and likelihood.** Identify the actual starting identity, required privileges, affected assets, and business consequence.
8. **Report and remediate.** Link every conclusion to source evidence and distinguish confirmed conditions from graph-derived hypotheses.

## Combine graph and host evidence

BloodHound is strongest when used with other evidence sources. Correlate graph relationships with:
- directory object attributes and effective ACLs;
- privileged group membership and nested groups;
- Kerberos delegation and encryption configuration;
- GPO links, SYSVOL permissions, and endpoint policy;
- local group membership and administrative shares;
- current sessions and endpoint telemetry;
- AD CS configuration and certificate issuance constraints;
- domain/forest trust configuration and authentication policy.

Do not assume the graph contains all these facts simply because a path is displayed.

## Finding quality

A reportable finding should state:
- the exact identity/object/host affected;
- the collected relationship or configuration evidence;
- the source artifact and collection time;
- the path prerequisites and independent validation performed;
- whether the path is candidate, partially confirmed, or confirmed;
- affected security boundary and realistic impact;
- limitations such as missing hosts, partial collection, stale sessions, or permission restrictions;
- remediation and a method to verify the change.

A BloodHound path is not a CVE. Map a weakness to CWE/CVE only when a specific weakness and applicable product/version are independently established.

## Defensive use

The same graph can support defensive review: remove unnecessary privileged memberships, reduce standing administrative rights, correct dangerous ACLs, constrain delegation, harden certificate templates, limit privileged logons, and improve monitoring. Retest after remediation with a fresh collection and compare snapshots rather than assuming a configuration change removed all derived relationships.
