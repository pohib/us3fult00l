---
kb_id: aptt.tools.burp-suite.troubleshooting
title: Burp Suite troubleshooting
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

# Burp Suite troubleshooting

For proxy failures, verify browser proxy settings, listener address/port, TLS trust in the dedicated browser, and certificate errors. If HTTPS works only for some hosts, inspect certificate pinning, mutual TLS, HTTP/2, or application proxy behavior. If history is noisy, confirm Scope filters and third-party traffic. If authentication drops, inspect cookie/token expiry, CSRF state, redirect handling, and browser session. For scanner issues, inspect crawl coverage, login sequence, exclusions, resource limits, and task errors. Preserve project file and logs securely; they may contain credentials. Do not disable TLS validation globally as a workaround.
