---
kb_id: aptt.tools.metasploit.auxiliary
title: Metasploit auxiliary modules
category: Tools/Metasploit
tags: [metasploit, security-tool, reference]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Metasploit Framework documentation
    publisher: Rapid7
    url: https://help.metasploit.com/Content/framework/about-msf.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Metasploit auxiliary modules

Auxiliary modules perform actions other than delivering an exploit payload, including scanners, protocol clients, fuzzers, and denial-of-service tests. The auxiliary category does not imply low impact. Review module source, target selection, rate, concurrency, authentication, and state-changing behavior. Start with read-only metadata collection where appropriate. Avoid DoS modules unless the test plan explicitly addresses availability impact and recovery. Preserve exact module options and logs.
