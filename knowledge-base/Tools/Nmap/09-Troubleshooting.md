---
kb_id: aptt.tools.nmap.troubleshooting
title: Nmap troubleshooting
category: Tools/Nmap
tags: [nmap, troubleshooting, network]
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
---

# Nmap troubleshooting

## No hosts appear up
Check target syntax, routing, interface, DNS resolution, discovery probes, firewall filtering, and whether the target requires a different approved vantage point. No response is not proof of absence. Use -Pn only when the target set is already correct and the increased scan workload is understood.

## All ports filtered
Inspect network path, host firewall, ACLs, source address, timing, and probe method. Do not relabel filtered as closed. Compare with known reachable services and document vantage point.

## Version detection is incomplete
Confirm ports are open/reachable, protocol is correct, TLS/proxy behavior, service probe limitations, and Nmap version. A missing version does not mean the service has no version.

## OS detection is unknown
Check whether the fingerprint had enough responsive open/closed port evidence; inspect confidence and alternatives. Middleboxes and virtualized networks may affect the fingerprint. Follow with authenticated inventory where permitted.

## XML is missing or malformed
Check output path permissions, disk space, process exit status, interrupted execution, and whether the output was truncated. Preserve stderr and partial artifact; do not overwrite the original.

## APTT Worker says adapter/profile unavailable
Confirm the requested profile exactly matches a registered implementation. The current Worker supports bounded quick_tcp and per-port-authorized service_detection only. NSE, UDP, OS detection, and arbitrary Nmap arguments are guidance-only.
