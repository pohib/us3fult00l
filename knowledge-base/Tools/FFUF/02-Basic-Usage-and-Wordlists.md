---
kb_id: aptt.tools.ffuf.basic-usage
title: FFUF basic usage and wordlists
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

# FFUF basic usage and wordlists

FFUF substitutes the keyword `FUZZ` in a URL, header, or request body. A typical lab-only directory discovery shape is `ffuf -w paths.txt -u https://lab.example/FUZZ`. The wordlist path and the insertion point must be explicit. Start with a small curated list, low request rate, and narrow target. Record wordlist source, version, hash, and encoding. Avoid huge wordlists as a first pass: they increase traffic, noise, and false positives. Confirm the application base path and virtual host before interpreting missing paths.
