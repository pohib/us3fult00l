---
kb_id: aptt.tools.ffuf.directory-discovery
title: FFUF directory and file discovery
category: Tools/FFUF
tags: [ffuf, web, fuzzing]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: ffuf official project documentation
    publisher: ffuf project
    url: https://github.com/ffuf/ffuf
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: ffuf wiki
    publisher: ffuf project
    url: https://github.com/ffuf/ffuf/wiki
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# FFUF directory and file discovery

Use a path wordlist with `FUZZ` at the intended URL path segment. Test known application roots first, then a small list of likely directories/extensions. Treat status codes as response observations, not proof that a resource is usable: 200 may be a soft-404, 301/302 may redirect to login, 401/403 may confirm a route exists but deny access, and 404 may be customized. Compare response size/words/lines against a known nonexistent path. Avoid recursive discovery until the initial response patterns are understood.
