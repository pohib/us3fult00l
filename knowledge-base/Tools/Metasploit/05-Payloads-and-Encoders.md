---
kb_id: aptt.tools.metasploit.payloads
title: Metasploit payloads and encoders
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

# Metasploit payloads and encoders

Payloads define post-exploitation behavior such as a command shell or Meterpreter session; encoders transform payload bytes and do not guarantee antivirus/EDR evasion. Select payload architecture, platform, transport, callback, and staged/stageless behavior only after reviewing target and network prerequisites. A payload may create listeners or outbound connections and can change target state. Do not generate or run payloads as a default validation step. APTT PoC generation/execution is a separate lifecycle and does not silently invoke Metasploit.
