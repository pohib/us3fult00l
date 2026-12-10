---
kb_id: aptt.tools.nuclei.troubleshooting
title: Nuclei troubleshooting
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

# Nuclei troubleshooting

If no results appear, verify target URL normalization, DNS, TLS, template path/update, filters, and template compatibility. If results are noisy, inspect matcher logic and compare with known-negative baselines. If 429/403 or connection errors appear, reduce rate and concurrency and stop if impact persists. Check template syntax and supported fields with the installed version. Preserve debug logs and raw JSONL.
