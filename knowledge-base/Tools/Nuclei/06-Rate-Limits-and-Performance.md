---
kb_id: aptt.tools.nuclei.rate-limits
title: Nuclei rate limits and performance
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

# Nuclei rate limits and performance

Nuclei controls global request rate and parallelism across templates/hosts. Use conservative rate, concurrency, bulk size, timeout, and retry settings; the rate-limit control can constrain overall request throughput. Start with one host and a small template set. Watch for 429, repeated 403, latency increases, and service errors; stop or back off if impact appears. Record all concurrency/rate options for reproducibility.
