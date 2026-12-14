---
kb_id: aptt.tools.bloodhound.platform-architecture
title: BloodHound platform, editions, and architecture
category: Tools/BloodHound
tags: [bloodhound, bloodhound-ce, architecture, installation, deployment]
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
  - title: BloodHound Community Edition custom installation
    publisher: SpecterOps
    url: https://bloodhound.specterops.io/get-started/custom-installation
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: BloodHound releases
    publisher: SpecterOps
    url: https://github.com/SpecterOps/BloodHound/releases
    source_type: primary-release
    accessed: 2026-12-04
    reliability: high
---

# BloodHound platform, editions, and architecture

## Scope and edition awareness

BloodHound is an identity-relationship analysis platform. Current Community Edition (CE) workflows use dedicated collectors such as SharpHound CE for Active Directory and AzureHound CE for Entra ID/Azure. BloodHound Enterprise has additional product capabilities and APIs; Enterprise-only features must not be assumed available in CE.

Legacy BloodHound and legacy collector documentation may describe different schemas, databases, import paths, and command-line flags. Before following a procedure, record the product edition, server version, collector version, and documentation generation.

## Main components

A typical CE deployment contains:
- the BloodHound application and web interface;
- a graph/data backend configured according to the supported release;
- one or more external data collectors;
- an ingestion path for collector ZIP/JSON output;
- analysis jobs that derive relationships and paths from ingested data.

The collector and analysis server are separate components. Running SharpHound does not itself produce a final assessment report; the collected data must be ingested, processed, and interpreted.

## Deployment and prerequisites

Use the official BloodHound CLI or current documented installation path. The custom-installation guide describes a container-based multi-tier deployment and its resource requirements. For larger directories, graph processing and collection size can materially increase CPU, memory, and storage needs.

Do not expose the web interface or database ports to untrusted networks by default. Keep the UI bound to localhost or a protected management interface, configure TLS for remote access, use unique credentials, and protect database volumes and backups. Never use example/default passwords in a real deployment.

## Compatibility record

For each assessment retain:
- BloodHound edition and exact server version;
- deployment method and backend type;
- SharpHound/AzureHound collector name, version, and checksum;
- supported collection format and import time;
- server/collector compatibility notes;
- relevant feature/edition limitations.

Use the collector version offered by the deployed CE instance where possible. Do not assume the latest collector release is compatible with every older server.

## APTT boundary

BloodHound is an external analysis platform, not APTT's authoritative project/engagement store. APTT must retain its own target identity, Scope decisions, evidence provenance, task state, and findings. BloodHound's graph and workspace context can supplement those records but cannot replace them.
