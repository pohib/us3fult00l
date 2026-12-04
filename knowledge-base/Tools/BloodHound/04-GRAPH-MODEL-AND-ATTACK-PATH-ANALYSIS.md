---
kb_id: aptt.tools.bloodhound.graph-analysis
title: BloodHound graph model and attack-path analysis
category: Tools/BloodHound
tags: [bloodhound, graph, attack-path, active-directory, identity, acl]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: BloodHound Community Edition documentation
    publisher: SpecterOps
    url: https://bloodhound.specterops.io/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: SpecterOps BloodHound query library
    publisher: SpecterOps
    url: https://queries.specterops.io/
    source_type: primary-resource
    accessed: 2026-12-04
    reliability: high
  - title: Microsoft Active Directory security best practices
    publisher: Microsoft Learn
    url: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# BloodHound graph model and attack-path analysis

## Graph concepts

BloodHound represents collected identity and infrastructure data as graph entities (nodes) and relationships (edges). In Active Directory analysis, nodes may represent users, groups, computers, domains, organizational units, Group Policy Objects, certificate authorities, and other supported object types. Edges represent relationships or permissions inferred from collected attributes and ACLs.

An edge is a modeled relationship, not an independent proof that an action will succeed in the current environment. The result depends on the collector coverage, object freshness, effective permissions, domain configuration, endpoint state, and relevant protocol protections.

## Read a path as a hypothesis

For every candidate path:
1. Identify the starting principal and the exact privilege/context assumed.
2. Read every edge in sequence and understand the underlying right or relationship.
3. Identify the object/host on which the edge applies and the required protocol.
4. Verify prerequisites such as group nesting, ACL inheritance, ownership, delegation, session presence, local rights, or certificate template settings.
5. Check whether source data is current and whether the collector actually observed the required objects.
6. Validate each important transition independently using a narrow, approved, low-impact check where possible.
7. Record the path as candidate, partially validated, or confirmed; never infer a successful compromise from a graph visualization alone.

## Common interpretation pitfalls

- **Stale sessions:** session relationships are time-sensitive and may no longer exist.
- **Incomplete collection:** missing computers, ACLs, or local group membership can hide or distort paths.
- **Nested groups:** effective membership may require resolving nested groups and domain/forest context.
- **ACL semantics:** rights such as write properties, ownership, DACL modification, replication, or password reset have different effects and object prerequisites.
- **Trusts:** a trust edge does not imply unrestricted access; direction, transitivity, SID filtering, selective authentication, and resource-side permissions matter.
- **Local administration:** local admin membership on one host is not domain-wide control.
- **Certificate services:** certificate-template or CA paths require template/CA configuration and enrollment conditions to be verified.
- **Version/edition differences:** edge names, analysis queries, and supported object types may change between BloodHound generations.

## Prioritize paths

Prioritize by business impact, reachability of the starting identity, number and sensitivity of affected assets, path prerequisites, evidence freshness, and confidence. Avoid ranking paths solely by the number of edges or a UI severity label.

For each selected path, retain:
- path/node/edge identifiers and query/version where available;
- source collection artifact and timestamps;
- affected identities and assets;
- prerequisite conditions and unresolved assumptions;
- independent validation evidence;
- remediation options and residual risk.

## Safe query use

Use the official SpecterOps query library and current documentation. Review a query before running it, especially if it is custom or mutating. Graph queries are for analysis; they do not themselves validate that a transition is executable or permitted.
