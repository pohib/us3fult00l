---
kb_id: aptt.tools.nuclei.custom-templates
title: Nuclei custom templates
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

# Nuclei custom templates

Write custom templates only for a clear, reproducible test case. Define metadata, protocol, request, payloads, matchers, extractors, and variables explicitly. Validate YAML/schema and test against a controlled local fixture. Avoid unsafe code execution, out-of-band callbacks, destructive requests, or unbounded payload expansion. Version and hash templates; review diffs before use. A custom template is not an APTT adapter or a policy exception.
