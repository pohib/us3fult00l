---
kb_id: aptt.tools.nmap.port-scanning
title: Nmap TCP port scanning
category: Tools/Nmap
tags: [nmap, tcp, ports, scanning]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap Port Scanning Techniques
    publisher: Nmap Project
    url: https://nmap.org/book/man-port-scanning-techniques.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Nmap Port Scanning Overview
    publisher: Nmap Project
    url: https://nmap.org/book/port-scanning.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap TCP port scanning

## Scan types
- `-sT`: TCP connect scan using the operating system's connect call.
- `-sS`: TCP SYN scan; generally requires raw-packet privileges.
- `-sA`: ACK scan for reachability/firewall-rule analysis; it does not determine whether a port is open.
- `-p`: choose exact ports/ranges; `--top-ports` selects a frequency-ranked set, not a complete port inventory.
- `-F`: fast scan over a smaller default port set; document the resulting coverage limitation.

## Example guidance
For a bounded TCP survey of the top 1000 ports on one explicitly selected lab host:
```sh
nmap -sT --top-ports 1000 192.0.2.10
```
This is operator guidance. The APTT Worker has a specific bounded quick_tcp profile; do not assume arbitrary flags or target ranges are supported by that adapter.

## Port states
Open means an application is accepting connections/packets. Closed means a probe indicates no listener at that moment. Filtered means filtering prevents a definitive open/closed determination. Unfiltered indicates probe reachability without open/closed resolution. open|filtered and closed|filtered represent ambiguity. These are scan observations, not permanent intrinsic properties of a port.

## Coverage
Record protocol, exact port list, scan type, privilege level, timing, retries, source interface, and start/end. A top-ports scan is not a full 1-65535 TCP scan. A TCP scan says nothing about UDP coverage.

## APTT
Only the registered quick_tcp profile is executable in the current Worker. Other scan types and custom flags remain guidance until implemented and tested.
