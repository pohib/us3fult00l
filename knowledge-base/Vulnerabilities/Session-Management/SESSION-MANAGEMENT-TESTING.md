---
kb_id: aptt.vuln.session-management
title: Session management testing
category: Vulnerabilities/Session-Management
tags: [sessions, cookies, tokens, logout]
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

# Session management testing

Review token entropy, rotation, expiration, logout invalidation, concurrent sessions, fixation, cookie flags, transport security, scope, and binding to authentication context. Use dedicated accounts and preserve token metadata without exposing token values. Test session renewal after login/privilege change and revocation after password reset or logout. Distinguish access/refresh tokens and browser cookies. A token that looks random is not proof of sufficient entropy; use Sequencer/statistical analysis only with an adequate sample and an approved collection plan.
