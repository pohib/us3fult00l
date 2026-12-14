---
kb_id: aptt.tools.owasp-zap.index
title: OWASP ZAP knowledge base index
category: Tools/OWASP-ZAP
tags: [owasp-zap, zap, web, api, dast, index]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: ZAP documentation
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP

OWASP ZAP is an intercepting proxy and web application security testing platform with manual exploration, passive analysis, active scanning, add-ons, an API, and automation capabilities.

## Chapters

- [01 — Architecture, installation, and proxy setup](01-ARCHITECTURE-INSTALLATION-AND-PROXY.md)
- [02 — Crawling and passive scanning](02-CRAWLING-AND-PASSIVE-SCANNING.md)
- [03 — Active scanning and policy](03-ACTIVE-SCANNING-AND-POLICY.md)
- [04 — Contexts, authentication, and users](04-CONTEXTS-AUTHENTICATION-AND-USERS.md)
- [05 — Automation Framework and API](05-AUTOMATION-FRAMEWORK-AND-API.md)
- [06 — Alerts, reports, and APTT import](06-ALERTS-REPORTS-AND-APTT-IMPORT.md)
- [07 — Troubleshooting and assessment workflow](07-TROUBLESHOOTING-AND-ASSESSMENT-WORKFLOW.md)

## APTT integration maturity

The current APTT capability registry declares OWASP ZAP as `import_only`: ZAP XML import is supported, but APTT does not launch ZAP or execute scans through a ZAP adapter. These articles are guidance for external operator-run ZAP workflows and interpretation of imported results. Do not represent ZAP scan execution as an APTT capability.
