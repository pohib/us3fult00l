---
kb_id: aptt.tools.metasploit.installation
title: Metasploit installation and architecture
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

# Metasploit installation and architecture

Install from the official Rapid7 distribution or supported OS package. Verify package source, version, architecture, and integrity. Metasploit Framework is modular: msfconsole is the primary interactive interface; modules include exploits, auxiliary, post, payloads, encoders, and other components. PostgreSQL-backed database features are optional to framework operation but useful for storing hosts, services, loot, and results. Keep the framework's database separate from APTT PostgreSQL. Do not mix credentials or workspace records between applications.
