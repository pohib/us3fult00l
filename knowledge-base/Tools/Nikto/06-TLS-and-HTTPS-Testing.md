---
kb_id: aptt.tools.nikto.tls
title: Nikto TLS and HTTPS testing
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

# Nikto TLS and HTTPS testing

Define HTTPS scheme and port explicitly. Verify certificate chain, hostname, protocol negotiation, redirects, and any TLS interception/proxy. TLS warnings may reflect lab certificates, reverse proxies, or scanner trust settings; distinguish transport configuration from application vulnerability. Preserve certificate metadata and exact URL. Do not disable certificate validation globally to suppress a scanner warning.
