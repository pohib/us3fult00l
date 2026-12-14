---
kb_id: aptt.tools.ffuf.filtering
title: FFUF matchers and filters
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

# FFUF matchers and filters

FFUF applies matchers to retain candidate responses and filters to remove unwanted responses. Common dimensions include status (`-mc`/`-fc`), response size (`-ms`/`-fs`), words (`-mw`/`-fw`), lines (`-ml`/`-fl`), regex (`-mr`/`-fr`), and response time (`-mt`/`-ft`). Matcher/filter combination mode matters: review the installed version's help and official wiki. Calibrate with known-existing and known-missing paths before a large run. A single size filter can hide real content when dynamic pages vary.
