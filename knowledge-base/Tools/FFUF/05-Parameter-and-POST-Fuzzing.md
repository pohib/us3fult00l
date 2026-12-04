---
kb_id: aptt.tools.ffuf.parameters
title: FFUF parameter and POST fuzzing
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

# FFUF parameter and POST fuzzing

Place `FUZZ` in one controlled query parameter or request body field. For JSON, set the correct content type and keep the JSON syntax valid. Example shape for a lab: `ffuf -w values.txt -u https://lab.example/search -X POST -H 'Content-Type: application/json' -d '{"q":"FUZZ"}'`. Parameter-name discovery and parameter-value testing are different questions; label the wordlist accordingly. Use a small payload set and low rate. Never use destructive values, mass account creation, payment actions, or state-changing requests without an explicitly reviewed test plan.
