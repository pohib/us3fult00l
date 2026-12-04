---
kb_id: aptt.tools.burp-suite.scope
title: Burp Scope and target management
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

# Burp Scope and target management

Configure suite/Project target Scope early. Use explicit scheme, host, port, and path rules; exclusions should be as specific as required. Verify include-subdomains behavior before enabling it because it can expand the tested surface. Filter Proxy history and Site Map to in-scope items and configure out-of-scope request handling to reduce accidental traffic. Burp's Scope is an application-local filter/boundary; it is not a substitute for APTT's persisted Engagement Scope, action policy, approvals, or audit. Reconcile both independently and never assume a Burp in-scope URL is automatically authorized in APTT.
