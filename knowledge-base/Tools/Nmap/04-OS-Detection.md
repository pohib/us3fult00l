---
kb_id: aptt.tools.nmap.os-detection
title: Nmap operating-system fingerprinting
category: Tools/Nmap
tags: [nmap, os-detection, fingerprint]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap OS Detection
    publisher: Nmap Project
    url: https://nmap.org/book/man-os-detection.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap operating-system fingerprinting

## Purpose
Nmap OS detection compares TCP/IP response characteristics with its fingerprint database. Results are guesses with match confidence and may include alternatives. Network middleboxes, virtualization, filtering, and limited port-state evidence can reduce accuracy.

## Common options
- `-O`: enable OS detection.
- `--osscan-limit`: restrict attempts to promising targets according to Nmap's criteria.
- `--osscan-guess` / `--fuzzy`: allow less exact matches; inspect confidence and imperfect-match notices.
- `--max-os-tries`: bound repeated fingerprint attempts.

## Example guidance
```sh
nmap -O --osscan-limit 192.0.2.10
```
This is operator guidance and is not an implemented APTT Worker profile.

## Interpretation
Store the exact OS match string, accuracy/confidence, alternatives, fingerprint availability, and raw output. Do not treat an OS family as a specific edition, build, package revision, or patch level. Follow up with authenticated OS/package inventory when permitted and available.

## APTT
The deterministic Planner may propose OS fingerprinting when live-host evidence lacks an OS match. The generated command remains guidance-only; the current Nmap Worker does not execute OS detection.
