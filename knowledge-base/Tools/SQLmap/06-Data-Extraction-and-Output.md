---
kb_id: aptt.tools.sqlmap.extraction
title: SQLmap data extraction and output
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

# SQLmap data extraction and output

Extraction options can retrieve database contents and create sensitive artifacts. Treat them as intrusive data-access operations, not ordinary diagnostics. Prefer proof that confirms the injection condition without retrieving real records. If data access is explicitly part of the assessment, constrain tables/columns/rows, use test data, document retention, and securely handle outputs. Preserve session/log artifacts with access controls and redact sensitive values from reports.
