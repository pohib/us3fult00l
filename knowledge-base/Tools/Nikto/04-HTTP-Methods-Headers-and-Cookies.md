---
kb_id: aptt.tools.nikto.http
title: Nikto HTTP methods, headers, and cookies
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

# Nikto HTTP methods, headers, and cookies

Review the HTTP methods and response headers Nikto reports in context. OPTIONS or TRACE responses require manual verification and do not automatically demonstrate impact. Custom headers may be needed for virtual hosting or application routing; avoid sending secrets in command-line arguments. Cookie handling affects authenticated behavior; note whether cookies are accepted/replayed and redact session values. Verify findings with direct request/response evidence.
