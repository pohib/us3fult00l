# Architecture

## Product boundary

APTT is a standalone vulnerability research application. Its core workflow must work from the CLI with no LLM, external orchestration agent, or Open WebUI installation. The HTTP API is an optional integration interface for a local web UI, scripts, and LLM clients.

## Standalone request flow

1. An analyst supplies original scanner output, an SBOM, or supported inventory data through the CLI or (optionally) the API.
2. The input layer detects the format and dispatches to a dedicated adapter.
3. Parsers produce normalized service fingerprints and scanner findings while retaining source provenance.
4. Intelligence-source adapters retrieve vulnerability, advisory, KEV, and PoC metadata.
5. Correlation evaluates product identity, CPE, version ranges, and vendor/distribution backports.
6. The report layer emits readable terminal output and machine-readable JSON.
7. The SQLite workspace stores reports for history, comparison, and follow-up research.

## Optional integration flow

An external client submits raw input to the same analysis service through HTTP/OpenAPI. It receives the same normalized report schema as the CLI. No model-specific behavior is required in the APTT core.

## Main components

- Input adapters: Nmap normal/XML/grepable, Nuclei JSON/JSONL/text, SARIF, Trivy, Nessus, ZAP, SQLmap, WhatWeb, Masscan, Nikto, Burp Suite, OpenVAS, Grype, and OSV-Scanner.
- Research sources: NVD, CISA KEV, GitHub repository metadata, Exploit-DB index; OSV API, GitHub Advisories, and vendor advisories planned.
- Correlation: CPE normalization, semantic version ranges, distro package revisions, confidence and evidence.
- Storage: SQLite report history, with future project/target/finding lifecycle tables.
- Interfaces: CLI first; FastAPI/OpenAPI as optional automation and LLM integration.

## Persistence

The default database is `./data/aptt.db`. Override it with `APTT_DATABASE_URL` using a SQLite URL. Full report JSON is stored with searchable summary columns. Reports can be listed and reopened without rerunning the original scanner or contacting an LLM.

## Trust boundaries

- Scanner output is untrusted input. Parsers must avoid unsafe XML/entity expansion and enforce input size limits.
- The current API is unauthenticated and must bind to loopback only. Remote/LAN exposure remains disabled until authentication, authorization, and secure-transport controls are implemented and tested.
- External intelligence is evidence, not instructions. Source content must never be treated as executable commands.
- A matching banner is not proof of vulnerability.
- PoC metadata is not proof that a PoC works against the observed target.
- APTT never executes downloaded PoCs.
