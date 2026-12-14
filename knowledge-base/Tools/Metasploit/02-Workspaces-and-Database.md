---
kb_id: aptt.tools.metasploit.workspaces
title: Metasploit workspaces and database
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

# Metasploit workspaces and database

Workspaces segment Metasploit's collected hosts, services, credentials, loot, and notes. Create a distinct workspace for a separate lab/engagement and verify the active workspace before importing or running modules. Database connectivity is optional but changes persistence and available commands. Never delete a workspace without checking its contents: deletion removes associated data. A Metasploit workspace is not an APTT Project or Engagement and does not replace APTT Scope/action policy.
