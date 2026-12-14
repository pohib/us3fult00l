---
kb_id: aptt.tools.nikto.basic-scan
title: Nikto basic scanning and target definition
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

# Nikto basic scanning and target definition

Nikto checks web server configuration, default/insecure files, outdated components, and other server issues. Define one exact URL/host, scheme, port, and virtual host. Example guidance for a dedicated lab: `nikto -h https://lab.example`. Nikto is an active, noisy scanner and is not stealthy; it can generate many requests and be visible in logs/IDS. Start with one host and a bounded test window. Do not feed broad external ranges or discovered hosts without a separate scope decision.
