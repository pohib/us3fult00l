---
kb_id: aptt.tools.bloodhound.data-ingestion
title: BloodHound data ingestion and quality validation
category: Tools/BloodHound
tags: [bloodhound, ingestion, zip, json, data-quality, provenance]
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

# BloodHound data ingestion and quality validation

## Supported input shape

BloodHound CE documentation describes ingestion of collector ZIP archives and JSON files through the UI or API. The CE UI provides a data-ingest workflow; the documented API includes a file-upload endpoint. Exact upload paths, authentication, and limits must be checked against the deployed server's API documentation.

Do not treat arbitrary JSON as a valid BloodHound collection. A valid input must match the collector/schema expected by the target server version.

## Preserve provenance before import

Before upload:
- calculate and retain the original archive/file SHA-256;
- record collector name, version, checksum, selected methods, source host, domain, and collection time;
- record the BloodHound CE server version and target workspace/instance;
- inspect archive contents and sizes without modifying the original;
- scan the file using the organization's approved malware/file-handling process;
- protect the archive as sensitive identity data.

Do not rename files in a way that destroys collection timestamps or source identity. Keep a read-only original and create a separate working copy if any transformation is required.

## Data-quality checks

After ingestion, verify:
- the server accepted the expected archive and reported completion;
- the intended domain and object types appear;
- collection timestamps are plausible and not confused with import time;
- duplicate/stale collections are understood;
- expected users, computers, groups, trusts, ACLs, and session relationships are represented where the selected methods should have collected them;
- failed or skipped collection methods are captured;
- the analysis/processing indicator has completed before interpreting graph results.

An upload accepted by the UI is not equivalent to a complete or current graph. A graph may contain stale sessions, missing hosts, incomplete ACL data, or partial domain coverage.

## Freshness and merging

BloodHound may merge new collection data into an existing graph. This is useful for incremental updates but makes collection freshness important. Record the collection timestamp and source artifact for every imported dataset. Do not assume a node or edge is current merely because it remains visible.

For time-sensitive relationships such as active sessions and local group membership, collect fresh data using the narrowest approved method. Keep prior snapshots or reports when comparison over time is required; do not overwrite the only evidence of an earlier state.

## API and access controls

Use the current CE API documentation for authentication and file upload. Keep API tokens out of command history and logs. Restrict the UI/API to trusted management interfaces, enable TLS for remote access, and use role-based access where supported. Do not expose the graph database directly to a user workstation or public network.

## APTT evidence handoff

The original ZIP/JSON artifact should remain immutable and linked to its SHA-256, collection metadata, and import event. Any future APTT importer must retain raw bytes, parser version, validation errors, server/collector compatibility, and the graph entities/relationships derived from each source record.
