---
kb_id: aptt.tools.nmap.udp-scanning
title: Nmap UDP scanning
category: Tools/Nmap
tags: [nmap, udp, ports]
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
---

# Nmap UDP scanning

## Method
`-sU` sends UDP probes to selected ports. Some common services receive protocol-specific probes. Silence is common and may produce open|filtered because the scanner cannot distinguish an open service that did not respond from a filtered path.

## Example guidance
```sh
nmap -sU -p 53,123,161 192.0.2.10
```
Use a deliberately limited port list first. UDP scanning can be slow due to timeouts and ICMP rate limiting.

## Interpretation
A UDP response can establish an open service. ICMP port-unreachable can indicate closed; other unreachable responses may indicate filtered. No response is not proof of open or closed. Version detection may help differentiate some open|filtered cases but does not guarantee a result.

## APTT
The current Worker does not implement a UDP scan profile. UDP commands are guidance-only; do not classify TCP scan results as UDP coverage.
