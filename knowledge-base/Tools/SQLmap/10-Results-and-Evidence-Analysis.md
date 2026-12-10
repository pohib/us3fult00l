---
kb_id: aptt.tools.sqlmap.evidence
title: SQLmap results and evidence analysis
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

# SQLmap results and evidence analysis

A useful result contains the exact vulnerable parameter, request, technique, payload/response evidence, timing baseline where relevant, DBMS fingerprint, tool version, and session/log references. Separate a detected injection from successful data retrieval or OS-level impact. Validate the minimum condition needed and preserve raw logs. APTT can import supported SQLmap output but does not infer a confirmed finding from a bare text label.
