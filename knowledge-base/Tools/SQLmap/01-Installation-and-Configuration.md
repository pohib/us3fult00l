---
kb_id: aptt.tools.sqlmap.installation
title: SQLmap installation and configuration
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

# SQLmap installation and configuration

Use the official sqlmap project source/release and verify version and provenance. SQLmap is Python-based; record Python/runtime version and exact commit/release. Review configuration and output directories. Keep session files and logs protected because they may contain requests, cookies, tokens, database metadata, and extracted values. Avoid installing untrusted tamper scripts or third-party forks.
