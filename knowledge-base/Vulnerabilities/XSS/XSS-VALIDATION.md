---
kb_id: aptt.vuln.xss
title: Cross-site scripting validation
category: Vulnerabilities/XSS
tags: [xss, browser, output-encoding]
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

# Cross-site scripting validation

XSS occurs when attacker-controlled data is interpreted as executable content in a browser context. Identify source, sink, context (HTML, attribute, JavaScript, URL, CSS), encoding, sanitization, and CSP. Test with inert markers and harmless proof payloads in a controlled account/browser. Distinguish reflected/stored/DOM-based behavior and assess whether another user can trigger it. Reflection alone is not XSS. Preserve request, response, DOM/rendering evidence, browser context, and affected role. Remediate with context-aware output encoding and safe DOM APIs.
