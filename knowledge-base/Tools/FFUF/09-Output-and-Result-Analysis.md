---
kb_id: aptt.tools.ffuf.output
title: FFUF output and result analysis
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

# FFUF output and result analysis

Save structured JSON output and retain the exact command, ffuf version, wordlist hash, target, time window, match/filter options, rate, and request count. Compare interesting results with a baseline nonexistent path and manually verify a small sample. Preserve status, size, words, lines, duration, redirect, URL, and input payload. Deduplicate equivalent paths while retaining original records. A result is a lead, not a confirmed vulnerability; follow up with direct request/response evidence and the appropriate application test.
