---
kb_id: aptt.vuln.idor-bola
title: IDOR and BOLA testing
category: Vulnerabilities/IDOR-BOLA
tags: [idor, bola, object-authorization, api]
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

# IDOR and BOLA testing

Insecure Direct Object Reference/Broken Object Level Authorization occurs when an application fails to enforce access to a referenced object. Create two test users/tenants with distinct synthetic objects. Capture an authorized request, change only the object identifier, and compare the result under the second identity. Test read and write operations separately, including nested IDs and bulk endpoints. A predictable ID is not itself a vulnerability. Confirm whether another principal's data was actually returned or state changed. Preserve owner, requester, object ID, role, request/response, and redacted evidence.
