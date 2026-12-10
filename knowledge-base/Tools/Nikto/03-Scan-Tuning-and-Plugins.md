---
kb_id: aptt.tools.nikto.tuning
title: Nikto scan tuning and plugins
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

# Nikto scan tuning and plugins

Nikto's tuning and plugin options select test categories and individual checks. Read the current plugin list and documentation before excluding or enabling checks. A narrower plugin selection can reduce traffic but may omit relevant coverage. Record exact plugin names, tuning settings, database version, and excluded tests. Do not assume a plugin is harmless from its label; inspect what requests it sends and whether it enumerates sensitive resources.
