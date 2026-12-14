---
kb_id: aptt.tools.sqlmap.basic-usage
title: SQLmap basic usage and target definition
category: Tools/SQLmap
tags: [sqlmap, security-tool, reference]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: sqlmap official usage wiki
    publisher: sqlmap project
    url: https://github.com/sqlmapproject/sqlmap/wiki/usage
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# SQLmap basic usage and target definition

SQLmap tests a specific HTTP request/parameter for injection behavior. Define exact URL, method, parameter, body, and authentication context. Start with the least intrusive detection settings and a single parameter. Use a deliberately vulnerable lab or explicitly selected test endpoint. Do not provide a broad URL list or crawl an application without reviewing scope, request volume, and state-changing behavior. APTT does not execute SQLmap.
