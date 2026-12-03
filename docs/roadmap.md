# Roadmap

## Milestone 0 — Foundation
- [x] Repository layout and Python package
- [x] FastAPI health endpoint
- [x] Nmap normal, XML, and grepable parsers
- [x] Nuclei JSON, JSONL, and text parsers
- [x] SARIF 2.1.0 ingestion for Semgrep/CodeQL/Trivy-compatible reports
- [x] Extract CVE/CWE identifiers and references from scanner findings
- [x] Shared normalized scanner finding model
- [x] Normalized service fingerprint model
- [x] Initial parser/API tests and CI workflow
- [x] Add standalone CLI: file/stdin input, human-readable and JSON output
- [x] Run CI and fix lint/test failures

## Milestone 1 — CVE intelligence
- [x] NVD API 2.0 exact-CVE lookup client
- [x] CISA KEV catalog client
- [x] CVE/CVSS/evidence models
- [ ] Add persistent cache, retries, and rate-limit backoff
- [ ] Deterministic tests with recorded fixtures

## Milestone 2 — Correlation
- [ ] CPE parsing and matching
- [ ] Version range evaluation
- [ ] Vendor and Linux distribution backport handling
- [ ] Explicit confidence rationale; no banner-only vulnerability claims

## Milestone 3 — PoC research
- [x] Public PoC reference discovery via GitHub repository metadata search
- [ ] Link and repository metadata checks
- [ ] Separate public PoC / validated PoC / in-the-wild exploitation statuses
- [ ] No automatic PoC execution

## Milestone 4 — LLM integration
- [ ] Stable POST /v1/analyze endpoint
- [ ] OpenAPI tool definition and Open WebUI setup guide
- [ ] Raw pasted Nmap output accepted directly
- [ ] JSON report examples

## Milestone 5 — Scanner expansion
- [ ] Burp Suite and OWASP ZAP importers
- [ ] Nessus and OpenVAS importers
- [ ] Nikto, SQLmap, WhatWeb and Masscan importers
- [ ] Generic SARIF and CycloneDX ingestion
- [ ] OS/package inventory inputs
- [ ] Web technology fingerprint inputs
- [ ] Windows, Linux, AD, wireless, mobile and IoT analyzers
