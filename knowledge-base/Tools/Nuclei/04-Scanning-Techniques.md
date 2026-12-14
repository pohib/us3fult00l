---
kb_id: aptt.tools.nuclei.techniques
title: Nuclei scanning techniques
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

# Nuclei scanning techniques

Nuclei supports multiple protocol template types and request workflows. Start with narrowly selected templates relevant to confirmed technologies. Review request count, payload expansion, redirects, authentication, headless behavior, and possible state changes. Avoid broad all-template scans as an initial test. A match is a template result that requires evidence review; inspect request/response and matcher logic before triage.
