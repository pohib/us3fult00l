---
kb_id: aptt.tools.sqlmap.advanced-api
title: SQLmap advanced testing and API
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

# SQLmap advanced testing and API

Advanced modes include custom request methods, JSON parameters, batch/noninteractive execution, and programmatic integration. API use should be isolated and driven by explicit target lists, timeouts, and a request budget. Do not enable file-system access, OS command execution, shell takeover, or database writes as generic validation. Such actions are separate high-impact operations and are not represented as an APTT adapter.
