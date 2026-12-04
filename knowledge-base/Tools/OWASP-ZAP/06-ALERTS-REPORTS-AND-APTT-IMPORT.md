---
kb_id: aptt.tools.owasp-zap.alerts-reporting
title: OWASP ZAP alerts, reporting, and APTT XML import
category: Tools/OWASP-ZAP
tags: [owasp-zap, alerts, reports, xml, import, evidence]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: ZAP features and alerts
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/start/features/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP API reference
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/api/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP alerts, reporting, and APTT XML import

## Alert structure and interpretation

A ZAP alert should be reviewed with its risk, confidence, affected URL/parameter, evidence, attack/request details, solution, reference, and originating scanner/rule. Exact fields vary by report format and version.

Do not equate ZAP's risk label with CVSS severity. ZAP risk is a scanner classification; CVSS requires a separate, evidence-based assessment of impact and exploitability. Likewise, an alert confidence label is not a confirmation state.

## Validate before reporting

For each high-priority alert:
1. Open the alert and inspect the originating request/response.
2. Verify the affected host/path is in scope.
3. Reproduce the behavior with a controlled request where appropriate.
4. Determine whether authentication, role, and application state affect the result.
5. Check whether the scanner evidence is a real weakness or an expected application behavior.
6. Record false-positive rationale or validation evidence.
7. Link the final finding to the exact scan, Context, rule, and raw artifact.

Use the report type supported by the installed version and preserve the original export. Reports should include scan time, target, ZAP version, add-on/rule versions, Context, authentication role, scan policy, crawl coverage, excluded paths, and unresolved errors.

## APTT XML import

The current APTT capability registry declares `zap_xml` as an import format and marks OWASP ZAP `import_only`. The XML import path is supported; APTT does not execute ZAP scans.

Keep the original ZAP XML report immutable. Record its SHA-256, source ZAP version, scan time, target, Context, and report generation settings. Review imported alerts as scanner observations, not automatically confirmed vulnerabilities. Preserve raw evidence and parser warnings.

Do not assume that HTML, JSON, Markdown, or Automation Framework output is accepted by the same importer. Check APTT's current import help and capability manifest for the exact supported format.

## Mapping to APTT findings

When an imported alert is normalized, keep:
- original alert name/plugin/rule ID;
- risk and confidence as reported by ZAP;
- affected URL, parameter, and method;
- evidence and other source fields;
- source artifact hash and import record;
- parser version and normalization warnings;
- APTT validation status separately from scanner status.

Deduplication must not merge unrelated endpoints or roles solely because alert names match. A finding should retain its provenance to the exact source report.
