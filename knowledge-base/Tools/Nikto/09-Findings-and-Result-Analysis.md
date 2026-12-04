---
kb_id: aptt.tools.nikto.findings
title: Nikto findings and result analysis
category: Tools/Nikto
tags: [nikto, security-tool, reference]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nikto official documentation wiki
    publisher: Nikto project
    url: https://github.com/sullo/nikto/wiki/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nikto findings and result analysis

Nikto reports informational observations and potential problems; not every item is a vulnerability. Check response evidence, server identity, affected path, HTTP status, content, and plugin/test identifier. Validate default files and version findings manually. A 200 response may be a soft-404 or generic page. An outdated banner may be inaccurate or backported. Keep severity/confidence separate from the raw scanner result and document false-positive rationale.
