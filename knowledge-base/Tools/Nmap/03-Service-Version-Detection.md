---
kb_id: aptt.tools.nmap.service-version
title: Nmap service and version detection
category: Tools/Nmap
tags: [nmap, service-detection, version, fingerprint]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap Service and Version Detection
    publisher: Nmap Project
    url: https://nmap.org/book/man-version-detection.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap service and version detection

## Purpose
After ports are discovered, version detection probes selected services to identify protocol, application, version, device type, OS hints, and sometimes CPE. Probe responses and signatures are heuristics; some services disclose incomplete or misleading information.

## Common options
- `-sV`: enable service/version detection.
- `--version-light`: use a lighter probe intensity than the default.
- `--version-intensity`: select probe intensity; higher values can send more probes and increase time/traffic.
- `-p`: restrict detection to explicit ports.

## Example guidance
```sh
nmap -sV --version-light -p 22,80,443 192.0.2.10
```
Only use ports that are part of the assessment's selected target context and permitted action policy.

## Interpretation
Preserve service name, product, version, extra info, hostname, device type, CPE, confidence/match details, and raw XML. Do not infer a package revision or patch status from a banner. A proxy may mask the backend service. Validate product/version against vendor evidence and package inventory.

## APTT
The Worker implements a constrained service_detection profile only for ports individually permitted by current Scope decisions. This does not imply all Nmap `-sV` combinations or arbitrary port lists are executable.
