---
kb_id: aptt.vuln.ssrf
title: SSRF validation
category: Vulnerabilities/SSRF
tags: [ssrf, url-fetch, network-boundary]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: OWASP Web Security Testing Guide
    publisher: OWASP
    url: https://wstg.owasp.org/latest/02-Introduction/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# SSRF validation

Server-Side Request Forgery occurs when an application makes a server-side request influenced by user input without adequate destination controls. Identify the fetch feature and permitted URL schemes, DNS behavior, redirects, proxying, and egress policy. Use a controlled callback endpoint owned by the assessor or a local test service; do not probe cloud metadata, internal networks, or third-party systems without explicit technical scope. Record DNS resolution, redirect chain, request timing, and callback evidence. A URL accepted by the application is not proof of server-side fetch.
