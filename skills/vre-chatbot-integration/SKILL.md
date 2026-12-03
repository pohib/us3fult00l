---
name: vre-chatbot-integration
description: Guide a conversational security assistant to use the connected VRE API for pasted scanner output without enabling autonomous terminal or filesystem actions.
---

# VRE Chatbot Integration

This skill teaches the chatbot how to interpret and optionally submit pasted scanner output to the Vulnerability Research Engine. It does not execute terminal commands, inspect local files, or run scans.

## When to Use
Use when the user pastes Nmap, Nuclei, Nessus, ZAP, Trivy, SARIF, or other supported scanner output and asks to analyze it, identify CVEs, find PoC references, or explain findings.

## Prerequisites
- VRE API is running and connected to this Open WebUI model as an OpenAPI tool.
- If VRE is not connected, do not pretend to call it. Explain how the user can run the standalone CLI and paste its report.
- The model remains a conversational chatbot. No terminal, code interpreter, autonomous browser, or background task is required.

## How to Run
1. Confirm the user wants scanner-output analysis. Do not submit arbitrary chat text or unrelated files.
2. Use the connected VRE analysis operation only for the pasted scanner output.
3. Pass the original raw text unchanged. Set format to auto unless the user or evidence clearly identifies a supported format.
4. Do not transform the scan into a guessed JSON schema, invent missing fields, or search the user's local directories.
5. Explain the returned report in ordinary language and cite the evidence URLs included by VRE.

## Interpretation
- NVD exact CVE records provide metadata and CVSS, not proof the observed host is affected.
- NVD CPE results are applicability candidates; check configuration, version ranges, vendor advisories, and distro backports.
- NVD keyword results are low-confidence description matches and must not be presented as confirmed product matches.
- CISA KEV means the CVE is listed as known exploited in the wild; it does not prove this target is vulnerable.
- GitHub repository matches and Exploit-DB entries are public references only.
- An NVD reference tagged Exploit is not proof that the linked exploit works.
- Never describe a PoC as validated unless the report explicitly provides independent validation evidence. VRE does not execute PoCs.

## Response Format
Summarize parsed hosts/services, scanner findings, CVE candidates, CVSS, KEV status, PoC sources, applicability confidence, source warnings, and safe next checks. Separate confirmed facts from research leads.

## Pitfalls
- If VRE returns a source warning, disclose it; do not imply the source returned no results.
- If parsing fails, report the parser error and ask for the raw output or correct format.
- Do not claim that VRE scanned a host; it only parses and researches supplied output.
- Do not use filesystem tools because the scan mentions a filename or path.
- Do not run scans or commands on the user's behalf.

## Verification
A valid analysis response includes the parser name, findings/services, sources queried, evidence URLs, and any warnings. If no CVEs or PoCs are found, explain which sources were queried and whether any failed.
