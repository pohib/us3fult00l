---
kb_id: aptt.tools.metasploit.scanning
title: Metasploit scanning and enumeration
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

# Metasploit scanning and enumeration

Use scanner modules only for a defined evidence gap. Confirm target identity, port/protocol, credentials, and expected output. Avoid overlapping scans with Nmap or other tools without a reason. Check module defaults and rate behavior. Enumeration results such as usernames, shares, or service banners are observations; validate provenance and access context. Do not infer domain membership, privilege, or vulnerability from one field.
