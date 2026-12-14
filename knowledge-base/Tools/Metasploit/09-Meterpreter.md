---
kb_id: aptt.tools.metasploit.meterpreter
title: Meterpreter session concepts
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

# Meterpreter session concepts

Meterpreter is an extensible payload/session environment. Its commands can enumerate host details, interact with files/processes, and perform post-exploitation operations. Treat each command as an action with a defined objective and impact; do not assume all commands are read-only. Verify session identity and privileges before use. Preserve command/output lineage and redact secrets. Avoid persistence, credential extraction, or file transfer unless explicitly included in the technical assessment plan.
