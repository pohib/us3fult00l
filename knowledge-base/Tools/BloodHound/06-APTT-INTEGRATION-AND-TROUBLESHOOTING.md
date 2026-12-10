---
kb_id: aptt.tools.bloodhound.aptt-integration
title: BloodHound APTT integration and troubleshooting
category: Tools/BloodHound
tags: [bloodhound, aptt, import, integration, troubleshooting]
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
  - title: BloodHound API — working with the API
    publisher: SpecterOps
    url: https://bloodhound.specterops.io/integrations/bloodhound-api/working-with-api
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# BloodHound APTT integration and troubleshooting

## Current APTT capability status

The APTT registry entry declares:
- domains: identity and Windows;
- platforms: Kali, Linux, and Windows;
- a planned `bloodhound_json` import format;
- planned Active Directory relationship analysis and collection import.

This is catalogue/planning metadata, not proof that the format importer, graph model, collection adapter, or BloodHound API integration is implemented. Do not report the tool as execution-ready or claim that APTT can parse BloodHound ZIP/JSON until code and automated tests demonstrate it.

## Intended integration boundaries

A future importer should:
- validate archive and JSON structure before parsing;
- enforce size, entry-count, compression-ratio, and path-traversal limits;
- reject symlinks, path escapes, duplicate/conflicting members, and malformed JSON;
- preserve original bytes and SHA-256;
- record collector/server version, domain, collection methods, timestamps, and import provenance;
- normalize supported nodes and edges with source-record references;
- distinguish missing/unknown data from negative observations;
- retain source freshness and collection coverage;
- map imported entities to an APTT engagement without merging authorization state across engagements.

A future graph-analysis service should retain the query/version and assumptions used to produce every candidate path. It must not turn a graph path into a confirmed access transition or authorize execution.

## Troubleshooting

| Symptom | Checks |
|---|---|
| Collector download unavailable | Confirm CE edition, server version, UI permissions, and official release availability |
| Collector fails to locate a domain/DC | Verify domain DNS, SRV records, DNS server, time synchronization, and domain-user context |
| Partial collection | Review selected methods, account permissions, endpoint reachability, firewall/RPC/SMB/LDAP visibility, and collector errors |
| Upload rejected | Confirm CE server/collector compatibility, archive integrity, JSON schema, API permissions, and server logs |
| Import accepted but graph appears incomplete | Wait for processing, verify collection method coverage, domain selection, and expected entity types |
| Paths appear implausible | Check stale sessions, missing ACL/host data, trust direction, nested groups, and edge prerequisites |
| Server restarts during processing | Review memory/CPU/storage, container health, and server logs before retrying |

Do not repeatedly upload the same artifact as a troubleshooting shortcut. Preserve the upload response and processing logs, and determine whether the server created a partial or duplicate import.

## Related APTT guidance

- [Active Directory security assessment](../../Endpoint-Security/Active-Directory/AD-SECURITY-ASSESSMENT.md)
- [Kerberos security assessment](../../Identity-Access-Security/Kerberos/KERBEROS-SECURITY-ASSESSMENT.md)
- [LDAP signing, TLS, and channel binding](../../Identity-Access-Security/LDAP/LDAP-SIGNING-AND-CHANNEL-BINDING.md)
- [Evidence collection protocol](../../00-KB-Core/EVIDENCE-COLLECTION.md)
