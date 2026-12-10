---
kb_id: aptt.blue-team.siem.log-management
title: Security log management and detection assessment
category: Blue-Team/SIEM
tags: [siem, logging, detection, telemetry, incident-response]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Guide to Computer Security Log Management
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/92/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Log Management
    publisher: NIST
    url: https://csrc.nist.gov/Projects/log-management
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Security log management and detection assessment

## Purpose
Evaluate whether security-relevant events are generated, transported, protected, retained, normalized, correlated, and made available to responders. A deployed SIEM does not prove critical sources are onboarded or detections work.

## Coverage model
- **Source inventory:** identity providers, endpoints, servers, network controls, cloud control planes, applications, databases, and security tools.
- **Event quality:** source identity, event/ingestion time, timezone, stable identifiers, outcome, actor, target, and required context.
- **Transport and integrity:** authenticated forwarding, buffering, loss monitoring, tamper resistance, and access controls.
- **Retention:** policy by data class, searchable window, archive integrity, and deletion lifecycle.
- **Detection:** use cases, data prerequisites, analytic logic, thresholds, suppressions, tuning history, and ownership.
- **Response:** alert routing, severity, runbooks, escalation, case linkage, and investigation feedback.

## Assessment workflow
1. Build a source-to-use-case matrix with owner, platform/version, event families, transport, expected volume, retention, and collection health.
2. Trace representative events from source generation through ingestion, normalization, storage, search, alert, and case.
3. Compare event and ingestion timestamps; identify clock drift, parsing failures, duplicates, truncation, and field loss.
4. Review privileged access to log sources, collectors, SIEM workspaces, alert rules, and archives.
5. For each detection, document its hypothesis, required telemetry, rule version, expected behavior, test data, alert output, tuning, and blind spots.
6. Verify alert-to-response workflow with controlled test events or tabletop scenarios; avoid disruptive production activity.
7. Record coverage gaps; missing telemetry is not evidence that an event did not occur.

## Evidence and interpretation
Preserve source configuration, sanitized sample events, parser version, ingestion metrics, retention settings, detection revisions, alert/case IDs, timestamps, and hashes. Distinguish source silence from collector failure, filtering, retention expiry, query limitations, and clock errors. A detection that did not fire may have lacked required fields or test preconditions.

## APTT integration
Reference and evidence-guidance material only. APTT can link imported log artifacts and detection evidence to an Engagement timeline; this article does not imply a SIEM connector or live log query adapter.
