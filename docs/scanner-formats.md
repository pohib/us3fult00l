# Scanner format compatibility

APTT accepts the original scanner output. The CLI and HTTP API use the same format detector and parser adapters.

## Supported inputs

| Scanner / ecosystem | Input format | Notes |
|---|---|---|
| Nmap | Normal text, XML, grepable | XML is preferred because it preserves the most metadata and NSE output |
| Nuclei | JSON, JSONL, text | CVE IDs, template IDs, severity, matcher, tags, references |
| SQLmap | Console/log text | Extracts positive SQL injection result markers, parameter, DBMS and target URL when present |
| Masscan | JSON | Open host/port/protocol inventory; service metadata when supplied |
| WhatWeb | JSON | Technology fingerprints; extracts plugin version fields for follow-up CVE research |
| Nikto | Text | Parses finding lines and CVE references |
| Burp Suite | XML issue export | Issue metadata, severity, confidence, references, CVE/CWE identifiers |
| OWASP ZAP | XML report | Alerts, risk, URL instances, references, CVE/CWE identifiers |
| Nessus | .nessus XML | Plugin findings, host, port, severity, CVSS and CVE/CWE references |
| Greenbone / OpenVAS | XML report | Result records, host/port, severity and CVE/CWE references |
| Trivy | JSON | Package vulnerability IDs, installed/fixed versions and references |
| Grype | JSON | Package, installed/fixed versions, severity, CVSS and CVE IDs |
| OSV-Scanner | JSON | Package/ecosystem, vulnerability IDs and CVE aliases |
| Semgrep, CodeQL and compatible tools | SARIF 2.1.0 | Generic static-analysis findings |

## Recommended export settings

Prefer structured exports over terminal display output whenever available:

- Nmap: XML (-oX) for the richest service and script metadata; normal text and grepable output are also accepted.
- Nuclei: JSONL (-jsonl) or JSON.
- Masscan: JSON (-oJ).
- Trivy and Grype: native JSON report.
- Burp, ZAP, Nessus and OpenVAS: XML report export.
- Semgrep and CodeQL: SARIF 2.1.0.
- SQLmap and Nikto: preserve the complete console/log output.

## CLI examples

\`\`\`bash
# Auto-detect the input format
aptt analyze scan-output.txt

# Explicit format when auto-detection is ambiguous
aptt analyze report.json --format grype_json

# Read a piped scanner output
cat nuclei.jsonl | aptt analyze --format nuclei_jsonl --json

# Disable online CVE and PoC lookups
aptt analyze scan-output.txt --no-enrich
\`\`\`

## Detection and limitations

format=auto uses format signatures and the first JSON/XML records to choose an adapter. If the format is ambiguous, pass --format in the CLI or set the format field in the API request.

There is no single output schema shared by every scanner, and a parser cannot reliably support every version, plugin, custom output mode, or third-party fork. APTT intentionally reports unsupported or unrecognized input instead of silently parsing arbitrary text as Nmap. Add a dedicated adapter and fixture test for each new format.

Parsers preserve original evidence where practical. They do not execute scans, exploit code, or PoCs. A scanner finding is evidence to investigate, not automatic proof that a host is exploitable.
