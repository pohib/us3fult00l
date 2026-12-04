---
kb_id: aptt.tools.nmap.firewall-filtering
title: Nmap firewall filtering and ambiguous states
category: Tools/Nmap
tags: [nmap, firewall, filtered, coverage]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap Reference Guide
    publisher: Nmap Project
    url: https://nmap.org/book/man.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Nmap Port Scanning Techniques
    publisher: Nmap Project
    url: https://nmap.org/book/man-port-scanning-techniques.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap firewall filtering and ambiguous states

## Interpret states carefully
Filtered means Nmap cannot determine whether a port is open or closed because packet filtering or another network obstacle prevents a definitive response. Unfiltered means the probe reached the port but open/closed could not be resolved. open|filtered and closed|filtered preserve ambiguity.

## Firewall analysis
ACK scanning can help identify whether probes are filtered, but it does not identify open ports. Compare results from documented vantage points and scan methods; differences may be caused by routing, stateful filtering, NAT, proxies, host firewalls, or rate limits.

## Avoid overclaiming
Do not call filtered ports closed. Do not claim a firewall rule is identified from a single ambiguous observation. Record source location, path, probe, response, time, and relevant network changes.

## APTT
The planner should request additional evidence only when it addresses a specific gap. It must not recommend increasingly intrusive scan types merely to force a definitive state.
