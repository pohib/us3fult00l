---
kb_id: aptt.tools.nmap.output-analysis
title: Nmap output formats and result analysis
category: Tools/Nmap
tags: [nmap, xml, output, evidence]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nmap Output Formats
    publisher: Nmap Project
    url: https://nmap.org/book/man-output.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nmap output formats and result analysis

## Formats
Nmap supports normal interactive output, XML, grepable output, and several output controls. XML is preferable for structured import because it preserves host, port, service, script, and scan metadata in a machine-readable form.

## Recommended capture
For repeatable evidence, preserve raw XML and stderr/exit status alongside the exact command, tool version, target list, timestamps, and environment. Do not rely only on copied terminal text when the original artifact is available.

## Interpretation checklist
- Host status and reason.
- Address type and resolved name.
- Port/protocol/state/reason.
- Service/product/version/extra information/CPE.
- OS matches and accuracy.
- Script output and script identity.
- Scan arguments, start/end times, elapsed time, and completion state.
- Warnings, skipped targets, timeouts, and truncation.

## APTT
The Nmap XML parser normalizes supported records and preserves source hash/provenance. Parser output is a derivative; the raw XML remains authoritative for what Nmap emitted. Partial parse errors must not erase valid records.
