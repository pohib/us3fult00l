# Vulnerability Research Engine (VRE)

VRE is a modular, source-driven vulnerability research service designed to connect security-focused LLMs in Open WebUI (and other clients) to reproducible vulnerability intelligence.

**Core workflow:** paste raw Nmap output (or submit Nmap XML/JSON) to the VRE tool. The engine parses and normalizes the scan, identifies service fingerprints, queries vulnerability sources, correlates affected-version data, checks exploitation catalogs, and returns a structured report for the LLM to explain.

The LLM is the user interface and reasoning layer; VRE is the evidence-gathering and correlation layer. VRE does not require a second language model.

## Design principles

- Accept raw scan text: do not require the LLM to convert terminal output into a custom schema first.
- Keep parsing, source lookups, version matching, and confidence decisions in deterministic code.
- Preserve provenance: every finding should include source URLs, retrieval time, and the evidence used.
- Distinguish a CVE record, a public PoC, a validated PoC, and confirmed exploitation in the wild.
- Never infer that a service is vulnerable from a banner/version string alone.
- Never automatically execute PoCs or exploit code.
- Support multiple LLM clients through a documented HTTP API and OpenAPI schema.
- Keep source connectors replaceable; no paid intelligence provider is required for the initial version.

## Planned data sources

- NVD CVE API 2.0
- CISA Known Exploited Vulnerabilities (KEV) catalog
- OSV API for package/ecosystem vulnerabilities
- GitHub Security Advisories (public data where available)
- Public PoC references (metadata and links only in the initial release)

Availability, rate limits, and coverage vary by source. An API key may improve NVD rate limits but is not mandatory for basic use.

## Planned integration

Open WebUI will expose VRE as an OpenAPI tool. A user can paste Nmap output into the chat; the LLM calls VRE with the original text, receives JSON evidence, and then explains the findings and proposes safe, authorized next checks.

## Status

Early development. The first milestone is a reliable Nmap text/XML parser, normalized service model, API endpoint, and deterministic tests. CVE source integrations and correlation follow in separate milestones.

## Development

Python 3.12 is the initial target. See `pyproject.toml` for dependencies and commands.

## Responsible use

Use VRE only to assess systems you own or are explicitly authorized to test. VRE performs information retrieval and correlation; it does not scan targets or execute exploits.
