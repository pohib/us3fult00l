---
kb_id: aptt.tools.nuclei.output
title: Nuclei output and result analysis
category: Tools/Nuclei
tags: [nuclei, security-tool, reference]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nuclei official documentation
    publisher: ProjectDiscovery
    url: https://docs.projectdiscovery.io/tools/nuclei/overview
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nuclei output and result analysis

Use JSONL or another structured format for machine ingestion and preserve raw output. Capture scanner version, template revision, exact target list, selected filters, rate settings, timestamp, and errors. Review template ID, matcher/extractor output, request/response evidence, severity, and references. Deduplicate repeated hits without deleting original records. APTT's importer normalizes supported Nuclei output; it does not imply APTT executed Nuclei.
