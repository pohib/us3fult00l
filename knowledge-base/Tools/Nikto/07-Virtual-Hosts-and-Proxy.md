---
kb_id: aptt.tools.nikto.vhosts
title: Nikto virtual hosts and proxy configuration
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

# Nikto virtual hosts and proxy configuration

For shared hosting, provide the correct hostname and SNI context; scanning an IP without the intended Host value may reach a default virtual host. When using an HTTP proxy, record proxy endpoint and whether it changes source address or TLS behavior. Compare direct and proxied results only when that comparison answers a defined question. Do not treat the proxy's response as the origin server without corroboration.
