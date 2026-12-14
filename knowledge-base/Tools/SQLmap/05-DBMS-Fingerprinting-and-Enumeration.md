---
kb_id: aptt.tools.sqlmap.dbms
title: SQLmap DBMS fingerprinting and enumeration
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

# SQLmap DBMS fingerprinting and enumeration

DBMS fingerprinting identifies candidate backend behavior from injection responses. Database enumeration can reveal schemas, tables, columns, and account metadata and may expose sensitive information. Do not dump databases by default. Define the minimum evidence required and use synthetic/test data where possible. Record DBMS fingerprint, technique, privileges inferred, and exact query evidence. A DBMS name does not prove a specific product version or database privilege.
