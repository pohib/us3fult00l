---
kb_id: aptt.tools.sqlmap.requests-auth
title: SQLmap HTTP requests and authentication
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

# SQLmap HTTP requests and authentication

Use a captured request file when headers, cookies, CSRF tokens, JSON bodies, or custom methods matter. Preserve Host, Content-Type, Origin, Referer, cookies, and token freshness. Use a dedicated test account. Avoid placing credentials in shell history or logs. If a session expires, update the request context rather than increasing test intensity. Redact secrets in imported artifacts and reports.
