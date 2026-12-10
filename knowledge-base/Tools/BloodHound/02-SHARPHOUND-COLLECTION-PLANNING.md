---
kb_id: aptt.tools.bloodhound.sharphound-collection
title: SharpHound CE collection planning
category: Tools/BloodHound
tags: [bloodhound, sharphound, active-directory, collection, ldap, windows]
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
  - title: SharpHound Community Edition collection
    publisher: SpecterOps
    url: https://bloodhound.specterops.io/collect-data/ce-collection/sharphound
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: SharpHound Community Edition flags
    publisher: SpecterOps
    url: https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: SharpHound source and releases
    publisher: SpecterOps
    url: https://github.com/SpecterOps/SharpHound
    source_type: primary-source
    accessed: 2026-12-04
    reliability: high
---

# SharpHound CE collection planning

## Collector role

SharpHound CE is the official BloodHound CE collector for Active Directory. It gathers directory and, depending on selected methods and permissions, domain-joined computer relationship data and produces JSON output, commonly packaged as a ZIP archive for ingestion.

Use the collector release compatible with the BloodHound CE server. Obtain it from the CE UI's collector download area or the official SpecterOps release repository. Verify the file's origin and checksum before execution.

## Plan collection from the question

Do not begin with the broadest collection mode by default. Define the question and select only the collection methods required to answer it. Common data areas include:
- directory objects and properties;
- security group membership;
- domain trusts and topology;
- directory ACL/permission relationships;
- Group Policy and OU relationships;
- local group membership on domain-joined computers;
- logged-on users and active sessions;
- certificate services and other specialized relationships where supported.

Collection method names and availability vary by collector release. Review the current SharpHound CE flags documentation and local `--help` output before use. Do not copy legacy method names into a CE invocation without checking compatibility.

## Scope and impact preflight

Before starting:
1. Bind the collection to the exact domain/forest and the approved source host.
2. Identify the domain controller/DNS context and the identity under which the collector will run.
3. List the intended collection methods and the hosts they may contact.
4. Determine whether the method queries only directory services or also connects to endpoints.
5. Review expected authentication, LDAP, SMB, RPC, and endpoint telemetry with the assessment owner/defenders.
6. Set the time window, concurrency/throttling constraints where supported, output path, retention, and stop conditions.
7. Confirm that the collection does not cross engagement exclusions or third-party boundaries.

A domain-wide or session-oriented collection may contact many endpoints and collect sensitive identity/session relationships. It is not equivalent to a passive LDAP metadata query. Avoid broad collection where a narrow DC-focused method can answer the question.

## Execution context and secret handling

SharpHound is designed to run in a domain user context. Use the least-privileged identity that can collect the required data. Record the identity and privileges without storing its password or ticket in the collection manifest. Do not put credentials into command-line arguments, PowerShell transcripts, screenshots, or APTT logs.

Do not disable LDAP certificate verification or signing protections merely to make collection succeed. Investigate the actual trust, certificate, signing, channel-binding, DNS, and time configuration first.

## Collection output

The collector produces structured JSON data and typically packages it into a ZIP archive. Preserve the archive unchanged, calculate a SHA-256 hash, record the collector version and selected methods, and keep the original artifact separate from any normalized/imported representation.

A collection that completes successfully is not proof of complete coverage. Permission errors, unreachable computers, filtered protocols, stale sessions, and skipped methods must be recorded as limitations.

## APTT integration status

APTT does not currently launch SharpHound or select its collection methods. APTT's BloodHound registry entry is planned/catalogue metadata. A future adapter must bind the domain, source host, collection methods, and expected endpoint set to the engagement before execution.
