---
kb_id: aptt.tools.nikto.authentication
title: Nikto authentication and session handling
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

# Nikto authentication and session handling

Nikto supports host authentication options and can use cookies or headers depending on configuration/version. Use dedicated low-privilege test accounts and short-lived sessions. Record authentication mechanism, role, realm, cookie scope, expiry, and whether the scan remained authenticated. Avoid putting passwords in shell history or process arguments where they may be exposed. A scan that receives login redirects or 401 responses may have incomplete authenticated coverage.
