---
kb_id: aptt.tools.owasp-zap.active-scanning
title: OWASP ZAP active scanning and scan policy
category: Tools/OWASP-ZAP
tags: [owasp-zap, active-scan, scan-policy, dast, impact, web]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Quick Start add-on
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/addons/quick-start/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP API reference — active scan
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/api/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP automate
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/automate/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP active scanning and scan policy

## Active scan behavior

ZAP active scanning sends crafted requests to the application to test for vulnerability conditions. It is not passive observation. Depending on the rule, payloads and request sequences can create, modify, or delete application data, trigger workflows, consume resources, or affect availability.

The Quick Start Automated Scan workflow can crawl a target and then start an active scan. Do not treat the one-field URL workflow as a harmless inventory operation.

## Pre-scan review

Before an active scan:
- confirm exact scheme, hostname, port, base path, virtual host, and resolved destination;
- define a ZAP Context with include and exclude patterns;
- verify that all in-scope URLs are included and destructive/out-of-scope routes excluded;
- choose the scan policy and inspect enabled rules, strength, and threshold;
- review authentication and user context;
- set duration, per-rule duration, host concurrency, and request-rate limits where supported;
- identify state-changing operations and test accounts/data;
- agree on monitoring, stop conditions, and recovery procedures.

A scan policy controls which rules run and how aggressively they test. Rule strength/threshold and add-on versions affect both coverage and false-positive rates. Preserve the policy and add-on configuration used for each run.

## Safe Mode and active testing

ZAP provides modes that restrict active functionality, including Safe Mode. Use a non-active mode for initial proxy setup and passive discovery. Switch to an active-capable mode only when the exact target and test profile have been reviewed. The mode selector is a tool-level safeguard, not a substitute for APTT Scope/action policy or engagement rules.

## Limitations

Automated active scanning cannot reliably detect business-logic flaws, all authorization issues, multi-step workflow errors, or every vulnerability requiring a human understanding of application state. It may also miss routes requiring complex client-side navigation or valid user sessions.

Do not interpret "no alerts" as "no vulnerabilities". Report crawl coverage, authentication success, rule set/version, scan duration, excluded paths, errors, and known blind spots.

## Result validation

For each important alert, inspect the originating request/response and reproduce the behavior with a controlled manual test where appropriate. Distinguish:
- scanner alert;
- reproducible anomalous behavior;
- confirmed vulnerability condition;
- demonstrated security impact.

Do not automatically promote scanner severity or confidence into a confirmed APTT finding without validation.
