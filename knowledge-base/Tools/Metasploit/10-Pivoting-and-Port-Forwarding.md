---
kb_id: aptt.tools.metasploit.pivoting
title: Metasploit pivoting and port forwarding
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

# Metasploit pivoting and port forwarding

Pivoting routes traffic through an established session to reach another network segment. Before configuring routes or port forwards, document the source session, destination subnet/host, port, direction, expected service, and cleanup plan. A route added to a framework does not make the destination part of APTT Scope. Evaluate every newly discovered destination against the current Engagement policy before any testing. Track candidate paths separately from confirmed lateral movement.
