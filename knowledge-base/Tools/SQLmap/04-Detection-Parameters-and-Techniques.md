---
kb_id: aptt.tools.sqlmap.detection
title: SQLmap detection parameters and techniques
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

# SQLmap detection parameters and techniques

SQLmap supports boolean-based blind, error-based, UNION-based, stacked-query, time-based blind, and inline-query techniques. Detection level/risk and technique selection change request count and impact. Begin with default low-risk settings and one parameter; raise testing breadth only when evidence and the approved test plan justify it. Time-based tests can increase latency and load. A detection result must be reviewed against request/response evidence and false-positive conditions.
