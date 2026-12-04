---
kb_id: aptt.security-operations.incident-response.workflow
title: Incident response evidence and investigation workflow
category: Security-Operations/Incident-Response
tags: [incident-response, evidence, triage, containment, recovery, nist]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: NIST SP 800-61 Rev. 3
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/61/r3/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: NIST Incident Response publications
    publisher: NIST
    url: https://csrc.nist.gov/Projects/incident-response/publications
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Incident response evidence and investigation workflow

## Purpose
Organize incident investigation as a risk-management capability integrated with preparation, detection, response, and recovery. This article is a workflow reference, not an incident commander playbook for every organization. Follow the organization's approved procedures, regulatory obligations, and evidence-handling requirements.

## Intake and triage
Record reporter/source, time received, affected assets/accounts, observed behavior, business impact, initial severity, confidence, and known constraints. Preserve original alerts and raw event identifiers. Distinguish an alert, an analyst hypothesis, a confirmed incident, and a confirmed root cause.

## Evidence handling
- Record collector, tool/version, source system, time zone, clock offset, acquisition method, and collection time.
- Preserve originals read-only where feasible; calculate hashes and maintain custody/transfer records.
- Normalize copies for analysis while retaining raw source artifacts.
- Record gaps caused by retention, disabled logging, endpoint isolation, encryption, or unavailable systems.
- Minimize collection of unrelated personal or sensitive data; redact secrets in working copies.

## Investigation sequence
1. Establish incident scope, critical assets, affected identities, and business services.
2. Build a timeline from endpoint, identity, network, application, cloud, and email telemetry.
3. Validate initial access and execution hypotheses against multiple independent sources.
4. Identify persistence, privilege changes, lateral movement, collection, and exfiltration evidence where relevant.
5. Determine affected data and operational impact; distinguish observed access from inferred exposure.
6. Coordinate containment actions with service owners and preserve evidence before disruptive changes where feasible.
7. Eradicate root causes, restore from trusted sources, and validate recovery.
8. Document lessons learned, control gaps, detection opportunities, and residual risk.

## Containment and recovery cautions
Containment can destroy volatile evidence or interrupt critical services. Document decision-maker, time, action, affected asset, expected side effects, and rollback. Do not isolate, wipe, disable, or modify systems solely because an automated alert fired without appropriate triage and operational authority.

## Reporting
Maintain a factual timeline, scope statement, evidence index, confidence levels, actions taken, impact, unresolved questions, recovery status, and recommendations. Separate confirmed facts from hypotheses and avoid unsupported attribution.

## APTT integration and maturity
APTT's evidence, timeline, assets, findings, and reports can organize assessment artifacts relevant to incident investigations. This knowledge article does not make APTT an incident response orchestration or endpoint containment platform.
