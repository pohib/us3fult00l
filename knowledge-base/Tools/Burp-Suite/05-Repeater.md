---
kb_id: aptt.tools.burp-suite.repeater
title: Burp Repeater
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

# Burp Repeater

Repeater lets an analyst modify and resend an HTTP or WebSocket message, compare behavior, and test hypotheses manually. Start from a captured request, preserve the baseline, and change one variable at a time. Record authentication context, role, object identifier, headers, body, response status/length, and relevant response differences. Use separate tabs/notes for distinct hypotheses. Repeated requests can trigger state changes; avoid destructive actions and use dedicated test data. Repeater is useful for validating scanner leads, but a response difference alone does not establish a vulnerability—interpret it against the application's intended behavior.
