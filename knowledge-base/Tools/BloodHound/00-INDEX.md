---
kb_id: aptt.tools.bloodhound.index
title: BloodHound knowledge base index
category: Tools/BloodHound
tags: [bloodhound, active-directory, attack-path, index]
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
---

# BloodHound

BloodHound models identity and access relationships as a graph and helps analysts investigate potential attack paths. Its findings are derived from collected directory/endpoint data and must be validated against current environment state.

## Chapters

- [01 — Platform, editions, and architecture](01-PLATFORM-AND-ARCHITECTURE.md)
- [02 — SharpHound collection planning](02-SHARPHOUND-COLLECTION-PLANNING.md)
- [03 — Data ingestion and quality](03-DATA-INGESTION-AND-QUALITY.md)
- [04 — Graph model and attack-path analysis](04-GRAPH-MODEL-AND-ATTACK-PATH-ANALYSIS.md)
- [05 — Evidence-led Active Directory assessment](05-EVIDENCE-LED-AD-ASSESSMENT.md)
- [06 — APTT integration and troubleshooting](06-APTT-INTEGRATION-AND-TROUBLESHOOTING.md)

## Product distinction

This section primarily covers the current BloodHound Community Edition (CE) and SharpHound CE workflow. Do not copy instructions for BloodHound Legacy, legacy SharpHound/PowerShell collectors, or Enterprise-only features into a CE assessment without checking edition and version applicability.

## APTT maturity

The APTT capability registry lists BloodHound with a planned `bloodhound_json` import format and planned Active Directory relationship analysis/collection import. This is not a claim that a production parser, importer, collector launcher, or graph-analysis adapter is implemented. Until verified in code and tests, these chapters are reference and operator guidance only.
