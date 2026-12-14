---
kb_id: aptt.vuln.authentication
title: Authentication testing
category: Vulnerabilities/Authentication
tags: [authentication, identity, login]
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

# Authentication testing

Authentication establishes the identity associated with a request; it does not decide what that identity may access. Review registration, login, password reset, MFA, account recovery, identity federation, and error handling as separate flows. Use dedicated accounts and controlled test data. Compare responses for valid/invalid users without enabling account lockout or credential stuffing. Record rate limits, lockout behavior, MFA state, session issuance, and recovery token lifecycle. Do not infer authentication bypass from a generic 200/302 response. APTT evidence should preserve request/response, account role, auth mechanism, timestamps, and secret-redacted token metadata.
