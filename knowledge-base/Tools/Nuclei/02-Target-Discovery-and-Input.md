---
kb_id: aptt.tools.nuclei.targets
title: Nuclei target discovery and input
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

# Nuclei target discovery and input

Nuclei accepts URLs, hosts, lists, and inputs produced by other discovery tools. Normalize target scheme, host, port, and path before scanning. Check for duplicate hosts, wildcard DNS, redirects, and shared hosting. Use an explicit allowlisted target file rather than piping an unreviewed discovery list. A target found by Nuclei or another scanner does not automatically become part of APTT Scope.
