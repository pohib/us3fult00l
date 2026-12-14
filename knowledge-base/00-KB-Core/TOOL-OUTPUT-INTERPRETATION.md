---
kb_id: aptt.core.tool-output-interpretation
title: Interpreting security tool output without overclaiming
category: 00-KB-Core
tags: [tool-output, parsing, interpretation, false-positives]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: NIST SP 800-115
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/115/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Nmap Reference Guide
    publisher: Nmap Project
    url: https://nmap.org/book/man.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Interpreting security tool output without overclaiming

Preserve raw observation separately from interpretation. Record artifact/line, tool/version, target/protocol/port/URL/time, parser/version/warnings, normalized value, confidence/rationale, and limitations.

## Output classes
Positive observation: something responded/was seen, not automatically a vulnerability. Negative observation: condition not observed by this method; state coverage. Filtered/blocked/timeout: underlying state unknown. Partial: preserve valid records and disclose incomplete coverage. Error: distinguish execution, target/network, authentication, unsupported option, and parser failure. Heuristic fingerprint: candidate product/OS; preserve alternatives. Scanner finding: tool-reported issue; validate rule, evidence, component, version, and false-positive conditions.

## Nmap
Port states describe what Nmap can determine from its vantage point and scan method. Filtered means filtering prevents a definitive open/closed determination. No open ports describes tested protocols/ports/timing/vantage point; it does not prove no services exist. Service/OS fingerprints do not prove package revision or patch level.

## CVE and web findings
Verify vendor/product, exact version/build/package, vendor affected/fixed range, distribution backports, configuration prerequisites, and component presence. CWE is a weakness class; CVSS is severity context. Reflection is not automatically XSS; an error is not automatically SQL injection; an unauthenticated route is not automatically an authorization bypass. Preserve request/response, auth/role, object ownership, parameter location, and reproducibility.

Tool output is untrusted text; safely render control characters and bound size/depth. Keep scanner-reported, analyst-triaged, diagnostic-confirmed, exploit-attempted, access-confirmed, and impact-confirmed states distinct. Empty findings do not prove the environment is secure; report coverage and gaps.
