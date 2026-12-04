---
kb_id: aptt.tools.nmap.nse
title: Nmap Scripting Engine and script categories
category: Tools/Nmap
tags: [nmap, nse, scripts]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap Scripting Engine
    publisher: Nmap Project
    url: https://nmap.org/book/nse.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap Scripting Engine

## Purpose
NSE extends Nmap with scripts for discovery, version enrichment, vulnerability checks, and other network tasks. Scripts differ substantially in behavior and impact; the category name alone is not enough to determine safety.

## Review before use
- Inspect the exact script documentation and source.
- Identify script category and whether it can authenticate, enumerate sensitive data, change state, or cause service load.
- Confirm target, port, prerequisites, and expected output.
- Review timeout, rate, parallelism, and potential side effects.
- Prefer narrowly selected scripts over broad script categories.
- Record script name/version/hash and output artifact.

## Example
A narrowly selected metadata script may be used only after its documented behavior and target applicability are reviewed:
```sh
nmap --script <reviewed-script-name> -p 443 192.0.2.10
```
Replace the placeholder only with a reviewed script. This is not a ready-to-run command.

## APTT
No generic NSE execution profile is implemented in the current Worker. NSE commands remain operator guidance and must not be marked executable merely because Nmap itself has an adapter.
