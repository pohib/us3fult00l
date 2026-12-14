---
kb_id: aptt.tools.nikto.installation
title: Nikto installation and configuration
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

# Nikto installation and configuration

Nikto is a Perl-based web server scanner. Install from the official sullo/nikto project or supported package and verify version, Perl dependencies, databases, and plugin files. Record `nikto -Version`/help output for the installed build and inspect the active nikto.conf path. Configuration can be loaded from multiple locations; determine which file wins before relying on settings. Update test databases only through the official project process and record the database revision.
