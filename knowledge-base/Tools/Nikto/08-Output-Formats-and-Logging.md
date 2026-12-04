---
kb_id: aptt.tools.nikto.output
title: Nikto output formats and logging
category: Tools/Nikto
tags: [nikto, security-tool, reference]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nikto official documentation wiki
    publisher: Nikto project
    url: https://github.com/sullo/nikto/wiki/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nikto output formats and logging

Nikto supports text and structured formats including XML, JSON, CSV, and HTML in supported versions. Select a format explicitly when automation depends on it. Preserve raw output, stderr, exit status, command, tool/database version, timestamps, and target. Protect logs because they may contain cookies, query values, or internal paths. Do not rely on console output alone for repeatable import.
