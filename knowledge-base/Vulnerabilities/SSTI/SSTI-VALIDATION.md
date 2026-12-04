---
kb_id: aptt.vuln.ssti
title: Server-side template injection validation
category: Vulnerabilities/SSTI
tags: [ssti, templates, expression-evaluation]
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

# Server-side template injection validation

SSTI occurs when untrusted input is evaluated as template syntax. Identify template engine and rendering context, then use harmless arithmetic/string expressions in a controlled lab. Distinguish ordinary reflection from server-side evaluation by comparing a benign literal and a non-destructive expression. Do not proceed to file access, command execution, or environment-variable extraction as a default proof. Record engine/version evidence, input location, output difference, and escaping context. Remediation separates data from template code and uses safe rendering APIs.
