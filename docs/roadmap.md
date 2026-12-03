# Roadmap

## Milestone 0 — Foundation
- [x] Repository layout and Python package
- [x] FastAPI health endpoint
- [x] Nmap text and XML parsers
- [x] Normalized service fingerprint model
- [x] Initial parser/API tests and CI workflow
- [x] Add standalone CLI: file/stdin input, human-readable and JSON output
- [x] Run CI and fix lint/test failures

## Milestone 1 — CVE intelligence
- [ ] NVD API 2.0 client with pagination, retries, and rate-limit handling
- [ ] CISA KEV catalog client and cache
- [ ] CVE/CVSS/evidence models
- [ ] Deterministic tests with recorded fixtures

## Milestone 2 — Correlation
- [ ] CPE parsing and matching
- [ ] Version range evaluation
- [ ] Vendor and Linux distribution backport handling
- [ ] Explicit confidence rationale; no banner-only vulnerability claims

## Milestone 3 — PoC research
- [ ] Public PoC reference discovery
- [ ] Link and repository metadata checks
- [ ] Separate public PoC / validated PoC / in-the-wild exploitation statuses
- [ ] No automatic PoC execution

## Milestone 4 — LLM integration
- [ ] Stable POST /v1/analyze endpoint
- [ ] OpenAPI tool definition and Open WebUI setup guide
- [ ] Raw pasted Nmap output accepted directly
- [ ] JSON report examples

## Milestone 5 — Expansion
- [ ] OS/package inventory inputs
- [ ] Web technology fingerprint inputs
- [ ] Windows, Linux, AD, wireless, mobile and IoT analyzers
