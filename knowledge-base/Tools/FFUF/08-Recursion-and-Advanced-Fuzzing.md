---
kb_id: aptt.tools.ffuf.recursion
title: FFUF recursion and advanced modes
category: Tools/FFUF
tags: [ffuf, web, fuzzing]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: ffuf official project documentation
    publisher: ffuf project
    url: https://github.com/ffuf/ffuf
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: ffuf wiki
    publisher: ffuf project
    url: https://github.com/ffuf/ffuf/wiki
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# FFUF recursion and advanced modes

Recursive mode can expand the request set rapidly and is version/option-sensitive. Begin with a narrow path list, explicit depth/recursion constraints, low concurrency, and a request budget. Multiple wordlists can use distinct keywords; understand the selected combination mode before running. Stop conditions such as repeated 403 responses may help reduce unnecessary load but are not a substitute for rate limits. Record recursion depth, wordlist combinations, exclusions, and request totals. Do not let a discovered path silently expand the target boundary.
