---
kb_id: aptt.security-operations.threat-hunting.workflow
title: Evidence-driven threat hunting workflow
category: Security-Operations/Threat-Hunting
tags: [threat-hunting, telemetry, hypotheses, detection, investigation]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: MITRE ATT&CK
    publisher: MITRE
    url: https://attack.mitre.org/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: NIST SP 800-61 Rev. 3
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/61/r3/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Evidence-driven threat hunting workflow

## Purpose
Threat hunting is a hypothesis-driven search for suspicious or malicious activity that may not have generated an actionable alert. A hunt is not proof of compromise by itself. Define the question, environment, telemetry, time range, and decision criteria before querying.

## Hypothesis design
A useful hypothesis identifies an observable behavior, affected platform, likely data sources, expected benign explanations, and what evidence would strengthen or weaken it. ATT&CK can help describe behavior, but technique labels should not replace a testable hypothesis.

## Hunt workflow
1. Define objective, hypothesis, asset population, time window, and analyst.
2. Inventory available telemetry and known gaps before interpreting an empty result.
3. Build a baseline of normal identities, hosts, processes, network paths, and administrative activity.
4. Query data in stages: broad discovery, focused filtering, then enrichment and correlation.
5. Validate unusual events against endpoint, identity, network, application, and cloud sources.
6. Record false positives, alternative explanations, and confidence.
7. Escalate confirmed incident indicators through the organization's response process.
8. Convert useful findings into repeatable detections with test data, expected results, and ownership.

## Evidence quality
Preserve query text/version, data source, time range/timezone, result count, event IDs, field normalization, and collection latency. Account for missing logs, parser changes, retention, clock skew, and endpoint coverage. No result can mean absence of behavior or absence of telemetry.

## APTT integration and maturity
APTT can link imported hunt results and event IDs to evidence, timeline, assets, and findings. It is not a SIEM query engine or autonomous threat-hunting platform. ATT&CK mappings are contextual and must retain rationale and confidence.
