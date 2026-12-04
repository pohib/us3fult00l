---
kb_id: aptt.core.search-protocol
title: Repeatable knowledge and vulnerability research
category: 00-KB-Core
tags: [search, research, triage, reproducibility]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: National Vulnerability Database
    publisher: NIST
    url: https://nvd.nist.gov/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: CISA Known Exploited Vulnerabilities Catalog
    publisher: CISA
    url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: CVE Program
    publisher: MITRE
    url: https://www.cve.org/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Repeatable knowledge and vulnerability research

Separate product identification, CVE verification, vendor applicability, advisory discovery, KEV status, PoC discovery, and diagnostic validation. Do not combine them into one vague query.

## Local KB search
Search exact CVE/CWE/CAPEC/ATT&CK/vendor IDs first; then normalized vendor/product/package names and aliases. Filter by platform, version, framework, protocol, tool, and assessment phase. Inspect canonical article, version boundary, sources, review date, and related articles. Draft/stale/poorly sourced material is a lead, not a conclusion. Record KB ID/version/hash when it informs a decision.

## External research sequence
1. CVE record: verify identifier and status.
2. Vendor advisory: affected/fixed ranges, prerequisites, mitigations, backports.
3. NVD: CVSS, CPE configurations, references, publication/update metadata.
4. CISA KEV: known exploitation listing; KEV does not prove host applicability.
5. PoC source: original repository/author/commit/release, supported versions, dependencies, validation status.
6. Independent corroboration: reputable reproducible research.
7. Package/backport: exact distribution package build and vendor security notice.

Preserve exact query, source, timestamp, filters, result ID, URL, supported claim, and primary/secondary status. Record unavailable sources. If product identity, version range, vendor advisory, or PoC provenance is unknown, report uncertainty and request missing context rather than filling gaps from model memory.

CVE identifies a vulnerability record; CWE classifies a weakness; CVSS scores severity; CPE names products; KEV catalogs known exploited vulnerabilities. None alone proves a specific asset is vulnerable or exploitable.
