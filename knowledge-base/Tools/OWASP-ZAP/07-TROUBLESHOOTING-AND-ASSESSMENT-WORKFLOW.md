---
kb_id: aptt.tools.owasp-zap.troubleshooting
title: OWASP ZAP troubleshooting and assessment workflow
category: Tools/OWASP-ZAP
tags: [owasp-zap, troubleshooting, web, dast, coverage, false-positive]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: ZAP getting started
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/start/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP API reference
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/api/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP Automation Framework
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/automate/automation-framework/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP troubleshooting and assessment workflow

## Common symptoms

| Symptom | Checks |
|---|---|
| No traffic appears | Browser proxy, ZAP listener, local firewall, browser profile, application reachability |
| HTTPS pages fail | Dedicated browser trust of ZAP CA, certificate chain, system clock, upstream TLS interception |
| Sites tree is incomplete | Context includes/excludes, starting URL, redirects, JavaScript navigation, authentication, crawler errors |
| Authenticated pages disappear | Session management, authentication verification, user configuration, token expiry, role-specific redirects |
| Passive scan appears unfinished | Remaining passive records, add-on state, messages still arriving |
| Active scan produces no results | Scan policy, enabled rules, target Context, input vectors, authentication, scanner logs |
| Too many alerts | Rule confidence/threshold, application-specific behavior, duplicate endpoints, add-on/rule versions |
| API calls fail | API key, loopback binding, source allowlist, endpoint/version, authentication and permissions |
| Automation plan fails | Plan validation, YAML schema, job order, add-on dependencies, relative file paths, exitStatus configuration |

## Evidence-led workflow

1. Record target, ZAP version, add-ons, and operator profile.
2. Configure a dedicated browser and proxy.
3. Define Context includes/excludes and authentication.
4. Explore critical workflows manually.
5. Crawl the application and document route coverage.
6. Complete passive scanning and triage alerts.
7. Review whether active scanning is required and permitted for the exact target and paths.
8. Configure a narrow scan policy, time/resource limits, and stop conditions.
9. Validate important alerts manually.
10. Export the report and preserve the raw artifact and configuration.
11. Import supported ZAP XML into APTT and retain scanner status separately from APTT finding validation.

## Stop conditions

Stop scanning if traffic leaves the approved target boundary, application availability degrades, destructive state changes occur, authentication causes unexpected account lockouts, secrets appear in logs, or the scanner behavior differs materially from the reviewed policy. Preserve the current scan state and notify the assessment owner according to the engagement procedure.

## APTT integration status

ZAP XML import is implemented as an import-only capability. ZAP execution, proxy lifecycle management, API control, Automation Framework generation, and automated scan scheduling are not currently implemented by APTT. Do not infer them from the registry entry.
