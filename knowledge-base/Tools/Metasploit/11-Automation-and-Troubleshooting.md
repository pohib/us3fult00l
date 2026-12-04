---
kb_id: aptt.tools.metasploit.automation
title: Metasploit automation and troubleshooting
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

# Metasploit automation and troubleshooting

Use resource scripts or RPC automation only with fixed, reviewed commands and explicit target lists. Avoid embedding secrets in scripts or shell history. Troubleshoot module failures by checking framework/database status, active workspace, module availability, required options, platform compatibility, network path, and session state. Preserve console logs and module metadata. Never rerun an exploit repeatedly as a generic troubleshooting step. APTT currently has no Metasploit execution adapter.
