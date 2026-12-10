---
kb_id: aptt.vuln.sqli
title: SQL injection validation
category: Vulnerabilities/SQL-Injection
tags: [sqli, database, input-validation]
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

# SQL injection validation

SQL injection occurs when untrusted input influences SQL syntax rather than being safely treated as data. Identify the parameter, request context, query behavior, and backend evidence. Begin with non-destructive differential tests and stable baselines. Error strings alone do not prove injection; timing tests require repeated controls and account for network jitter. Do not enumerate or dump database contents as a default validation step. Use parameterized-query remediation and least-privilege database accounts. Preserve exact request/response and minimal proof.
