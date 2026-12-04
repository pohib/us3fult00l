---
kb_id: aptt.tools.burp-suite.history
title: Burp HTTP history and Site Map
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

# Burp HTTP history and Site Map

HTTP history records requests and responses passing through Burp. The Site Map organizes discovered application content by domain, directory, file, and parameterized request; entries may originate from browsing, crawling, scanning, or manual import. Distinguish requested content from predicted/linked content that has not yet been fetched. Filter by host, status, MIME type, method, and scope. Inspect request/response pairs before sending them to Repeater or another tool. Third-party analytics, CDNs, identity providers, and embedded services may appear; do not assume they are in scope. Preserve request context, authentication role, and response evidence.
