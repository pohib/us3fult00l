---
kb_id: aptt.tools.burp-suite.proxy
title: Burp Proxy and HTTP interception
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

# Burp Proxy and HTTP interception

Burp Proxy sits between a browser/client and the target, allowing requests and responses to be intercepted, inspected, and modified. Start with passive observation and HTTP history; enable interception only when needed. Use a dedicated browser configured to Burp and verify the target host/port before forwarding. HTTPS interception requires trusting Burp's CA in the dedicated test browser; never export or distribute the private CA key. Intercepting/modifying requests can affect application state, so use non-production/lab environments where possible and avoid replaying payment, deletion, email, or account-change operations without a reviewed plan. Source: official Proxy documentation.
