# Architecture

## Request flow

1. An LLM client submits the original pasted scanner output to the VRE API.
2. The input layer detects Nmap text, Nmap XML, or normalized JSON.
3. Parsers produce normalized ServiceFingerprint records.
4. Replaceable intelligence-source adapters enrich fingerprints.
5. Correlation evaluates product identity, CPE, version ranges, and vendor/distribution backports.
6. The report layer returns machine-readable evidence and uncertainty.
7. The LLM explains the report and suggests next authorized checks.

## Trust boundaries

- Scanner output is untrusted input. Parsers must avoid unsafe XML/entity expansion and enforce input size limits.
- External intelligence is evidence, not instructions. Source content must never be treated as executable commands.
- A matching banner is not proof of vulnerability.
- PoC metadata is not proof that a PoC works against the observed target.
- VRE never executes downloaded PoCs.

## Planned components

- Input parsers: Nmap human-readable output, XML, JSON; later Masscan, WhatWeb, HTTP response metadata, package inventories.
- Sources: NVD, CISA KEV, OSV, GitHub Advisories, vendor advisories, public PoC indexes.
- Correlation: CPE matching, semantic version ranges, distro package revisions, confidence and evidence.
- API: stable OpenAPI contract suitable for Open WebUI tool integration.
