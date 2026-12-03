# us3fult00l - Vulnerability Research Engine (VRE)

VRE is a standalone, evidence-driven vulnerability research tool. It can be used directly from a terminal or exposed as an HTTP API for Open WebUI and other LLM clients. **No LLM is required to run VRE.**

## Two ways to use VRE

### 1. Standalone terminal (CLI)

Pass raw scanner output as a file or through stdin. VRE identifies supported formats and parses them itself; you do not need to convert terminal output into JSON.

```powershell
# Read a saved Nmap text output and print a readable summary
vre analyze .\scan.txt

# Read Nmap XML explicitly and save a machine-readable report
vre analyze .\scan.xml --format nmap_xml --output .\report.json

# Pipe terminal output into VRE and print JSON
nmap -sV -oN - 192.0.2.10 | vre analyze --json

# Paste multiline scanner output manually, then enter .end on a separate line
vre analyze --paste

# Start the local HTTP API
vre serve
```

Running `vre` without a subcommand also starts the API for backward compatibility. Use `vre --help` and `vre analyze --help` for CLI options.

### 2. LLM integration (HTTP API)

A user pastes raw scanner output into Open WebUI. The model calls VRE with the original text, receives structured evidence, and explains the report. The API and CLI share the same parsers and report models.

- Health: `GET http://127.0.0.1:8765/health`
- Analysis: `POST http://127.0.0.1:8765/v1/analyze`
- Report history: `GET http://127.0.0.1:8765/v1/reports`
- Saved report: `GET http://127.0.0.1:8765/v1/reports/{id}`
- Compare reports: `GET http://127.0.0.1:8765/v1/reports/{before_id}/compare/{after_id}`
- OpenAPI: `http://127.0.0.1:8765/openapi.json`
- Interactive docs: `http://127.0.0.1:8765/docs`

See [docs/input-modes.md](docs/input-modes.md) for file, stdin, paste and API input examples, and [docs/scanner-formats.md](docs/scanner-formats.md) for supported scanner exports and [docs/open-webui.md](docs/open-webui.md) for chatbot-only API setup. VRE does not ship or manage prompt Skills.

## Local report history

Every CLI/API analysis is saved to a local SQLite database by default (`./data/vre.db`). Use `vre history list` to browse reports and `vre history show <ID>` to reopen one. Use `vre analyze --no-store` to skip persistence for a one-off run. Change the database location with `VRE_DATABASE_URL`, for example `sqlite:///D:/VRE/data/vre.db` on Windows. NVD responses are cached for 6 hours and the CISA KEV catalog for 24 hours by default; configure `VRE_NVD_CACHE_TTL_SECONDS` and `VRE_KEV_CACHE_TTL_SECONDS` to change these periods. Transient NVD/KEV failures are retried up to `VRE_SOURCE_RETRY_ATTEMPTS` times with exponential backoff (`VRE_SOURCE_RETRY_BACKOFF_SECONDS`). NVD pacing defaults to one request every 6 seconds without an API key and every 0.6 seconds with one; adjust with `VRE_NVD_MIN_INTERVAL_SECONDS` and `VRE_NVD_API_KEY_MIN_INTERVAL_SECONDS`.

## Design principles

- Accept original scan text; do not require the LLM to normalize it first.
- Preserve Nmap host, NSE, TLS certificate, HTTP fingerprint and unknown-service evidence; weak identity hints are searched separately from confirmed product/version fingerprints.
- Keep parsing, source lookups, version matching, and confidence decisions in deterministic code.
- Preserve provenance: every finding should include source URLs, retrieval time, and evidence.
- Distinguish a CVE record, a public PoC, a validated PoC, and confirmed exploitation in the wild.
- Never infer vulnerability from a banner/version string alone.
- Never automatically execute PoCs or exploit code.
- Keep source connectors replaceable; no paid intelligence provider is required for the initial version.

## Planned data sources

- NVD CVE API 2.0 (implemented for exact CVE IDs and supplied CPEs)
- CISA Known Exploited Vulnerabilities (KEV) catalog (implemented)
- GitHub repository search for public PoC references (implemented, metadata only)
- NVD reference entries tagged Exploit (implemented, unvalidated references)
- Exploit-DB CSV index lookup by CVE (implemented, metadata only; no exploit downloads)
- Bounded NVD keyword search for service product/version fingerprints without CPE (implemented, low-confidence research leads)
- OSV API for package/ecosystem vulnerabilities (planned)
- GitHub Security Advisories (public data where available; planned)

Availability, rate limits, and coverage vary by source. An API key may improve NVD rate limits but is not mandatory for basic use.

## Current status

Early development. The parser layer currently supports Nmap normal/XML/grepable output, Nuclei JSON/JSONL/text, SARIF 2.1.0, Nessus XML, OWASP ZAP XML, Trivy JSON, SQLmap text, WhatWeb JSON, Masscan JSON, Nikto text, Burp Suite XML, Greenbone/OpenVAS XML, Grype JSON, and OSV-Scanner JSON through both CLI and API. Additional scanner formats are added as tested adapters; there is no universal format shared by every scanner. NVD CVE/CPE and bounded product/version keyword lookups, CISA KEV enrichment, GitHub repository search, Exploit-DB metadata lookup, and NVD Exploit-tagged reference extraction are implemented. Keyword results and PoC links remain research leads; strict affected-version and distro-backport correlation remain in progress. The tool does not scan targets or execute exploits.

## Development

Python 3.12 is the initial target. See `pyproject.toml` for dependencies and commands.

## Responsible use

Use VRE only to assess systems you own or are explicitly authorized to test. VRE performs parsing, information retrieval, and correlation; it does not scan targets or execute exploits.
