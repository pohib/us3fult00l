---
name: scanner-output-triage
description: Triage raw Nmap, Nuclei, Nessus, ZAP, Trivy and SARIF output while preserving evidence and avoiding unsupported claims.
---

# Scanner Output Triage

## Supported input families
Recognize Nmap normal/XML/grepable/NSE output, Nuclei text/JSON/JSONL, Nessus XML, OWASP ZAP XML, Trivy JSON, and SARIF 2.1.0.

Do not assume every tool output is JSON. Preserve original evidence.

## Preferred workflow
1. If VRE is connected, submit the original pasted scanner output unchanged to its analysis operation. Do not rewrite it into a schema first.
2. Inspect parser name, findings, services, warnings, source status, and evidence.
3. Deduplicate identical findings while preserving separate endpoints and source references.
4. Separate scanner observations from independently verified vulnerability intelligence.
5. Extract host, port, protocol, service, product, version, CPE, URL, template/plugin ID, CVE, CWE, severity, package, and fixed-version data when present.
6. Never invent missing versions, CPEs, CVEs, URLs, or target identities.
7. If parsing fails, report the exact error and request the relevant raw excerpt or explicit format. Never silently discard input.

## Interpretation
- A service banner is an observation, not proof of vulnerability.
- A Nuclei match requires review of template confidence, matcher evidence, and endpoint context.
- Preserve installed and fixed package versions.
- CISA KEV membership indicates known exploitation in the wild, not that the scanned host is vulnerable.
- A public PoC link is a research lead, not proof that it works or applies.
- Keep applicability unknown until version ranges, vendor advisories, configuration, and backports are checked.
- A missing source response does not mean no vulnerabilities exist.

## Output
Summarize exposed services, high-confidence findings, CVE candidates and applicability, KEV status, unvalidated PoC references, warnings, parsing gaps, and safe next verification steps.

Do not execute scanners, exploit code, or PoCs merely because a report contains a finding.
