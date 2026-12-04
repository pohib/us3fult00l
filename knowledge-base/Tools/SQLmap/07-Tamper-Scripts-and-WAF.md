---
kb_id: aptt.tools.sqlmap.tamper-waf
title: SQLmap tamper scripts and WAF interactions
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

# SQLmap tamper scripts and WAF interactions

Tamper scripts modify payload representation and can change detection behavior. Review each script and its effect on the request before use; avoid combining scripts without understanding ordering. WAF blocking or normalization can produce false negatives or misleading timing/response differences. Do not treat evasion as a default objective. Record WAF evidence, request transformations, and limitations; never claim that a WAF was bypassed solely because one payload returned a different status.
