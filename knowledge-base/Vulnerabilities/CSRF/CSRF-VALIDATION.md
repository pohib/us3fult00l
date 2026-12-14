---
kb_id: aptt.vuln.csrf
title: CSRF validation
category: Vulnerabilities/CSRF
tags: [csrf, browser, cookies]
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

# CSRF validation

Cross-Site Request Forgery abuses a victim browser's authenticated state to submit an unintended request. Identify state-changing endpoints and the authentication mechanism. Review CSRF tokens, SameSite cookie settings, Origin/Referer validation, content-type handling, and custom-header requirements. Validate only against a test account and a reversible action. A missing token in one request is not sufficient if another control blocks cross-site submission. Distinguish cookie-authenticated browser flows from bearer tokens not automatically attached by browsers. Django's CSRF middleware has specific behavior; consult its current security documentation.
