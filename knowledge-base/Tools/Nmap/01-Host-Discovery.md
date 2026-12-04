---
kb_id: aptt.tools.nmap.host-discovery
title: Nmap host discovery
category: Tools/Nmap
tags: [nmap, discovery, ping-scan]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap Host Discovery
    publisher: Nmap Project
    url: https://nmap.org/book/man-host-discovery.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap host discovery

## Purpose
Host discovery reduces a target set to hosts that appear active from the scanner's vantage point. Nmap supports multiple discovery probes; network filtering and host behavior affect results.

## Common options
- `-sn`: host discovery without a subsequent port scan.
- `-Pn`: skip ordinary host discovery and treat targets as online for requested scan stages; this can substantially increase work because every supplied address is attempted.
- `-sL`: list targets without sending ordinary probes to the targets; reverse DNS may still occur unless disabled.
- `-PE`, `-PS`, `-PA`, `-PU`: select ICMP, TCP SYN, TCP ACK, and UDP discovery probes respectively. Confirm exact semantics against the installed Nmap version.

## Example guidance
For a single explicitly selected lab IP, a basic host-discovery-only check may use:
```sh
nmap -sn 192.0.2.10
```
This is an example, not an APTT execution profile. Do not substitute broad CIDRs or external ranges without an explicit assessment target decision.

## Interpretation
A response indicates reachability through the tested path, not necessarily a physical host (proxies, NAT, and network devices can respond). No response does not prove the host is absent. Record probe type, vantage point, route, time, and filtering limitations.

## APTT
The current APTT Worker does not implement a generic Nmap host-discovery profile. Treat this section as operator guidance unless a future adapter is registered and tested.
