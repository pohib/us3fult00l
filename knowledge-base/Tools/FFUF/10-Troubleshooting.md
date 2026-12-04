---
kb_id: aptt.tools.ffuf.troubleshooting
title: FFUF troubleshooting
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

# FFUF troubleshooting

If all results match, establish a known-missing baseline and inspect soft-404 behavior. If no results appear, check URL, TLS, Host/SNI, wordlist encoding, keyword placement, authentication, rate limiting, and matcher/filter logic. If responses vary, compare size/word/line distributions and redirects rather than relying on one filter. For 429/403 or connection failures, reduce rate/concurrency and stop if service impact is observed. Preserve debug logs and JSON output; never increase load blindly. APTT currently imports no ffuf-native output adapter and does not execute ffuf.
