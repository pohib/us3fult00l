---
kb_id: aptt.tools.ffuf.headers-auth
title: FFUF headers, cookies, and authentication context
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

# FFUF headers, cookies, and authentication context

FFUF can place `FUZZ` in headers and can replay supplied cookies/authorization headers. Treat session cookies, bearer tokens, API keys, and CSRF tokens as secrets: do not store them in command history, reports, or KB examples. Use a dedicated test account and a short-lived credential where possible. Record role, session state, request headers, and whether the endpoint was authenticated. Authentication can change response size/status, so calibrate matchers separately for anonymous and authenticated contexts. Redact secrets from captured requests.
