---
kb_id: aptt.tools.burp-suite.intruder
title: Burp Intruder
category: Tools/Burp-Suite
tags: [burp-suite, web, http, api]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Burp Suite documentation
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/contents
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Burp Proxy
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/desktop/tools/proxy
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Burp Target Scope
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/desktop/tools/target/scope
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Burp Intruder

Intruder automates repeated requests with payloads inserted at defined positions. Review payload positions, attack type, payload source, processing rules, resource pool, and request rate before starting. Use small curated lists and low concurrency for initial validation. Intruder can be used for input fuzzing and controlled enumeration, but brute-force, account lockout, resource exhaustion, and state-changing operations have significant impact. Set a clear stop condition and request budget. Keep the exact base request, payload list/hash, attack configuration, result export, and authentication context. APTT has no Intruder execution adapter.
