---
kb_id: aptt.tools.ffuf.vhosts
title: FFUF virtual-host and subdomain fuzzing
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

# FFUF virtual-host and subdomain fuzzing

Virtual-host testing substitutes a candidate hostname into the HTTP Host header while connecting to a known endpoint. Subdomain discovery tests candidate DNS names and is a separate workflow; HTTP Host fuzzing does not prove DNS records exist. Preserve the resolved IP, SNI, Host header, response certificate, redirects, and status. Be careful with wildcard DNS and catch-all virtual hosts: compare a random nonexistent label as a baseline. Do not broaden beyond the selected domain boundary or infer that discovered names are in Scope automatically.
