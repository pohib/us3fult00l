---
kb_id: aptt.methodology.engagement-lifecycle
title: Evidence-led penetration testing lifecycle
category: Methodologies/Penetration-Testing
tags: [methodology, engagement, lifecycle, coverage]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 365
sources:
  - title: NIST SP 800-115
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/115/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Evidence-led penetration testing lifecycle

## Engagement setup
Define objective, targets, assessment profile (Black/Gray/White-box), time window, technical Scope inclusions/exclusions, permitted action categories, operating mode, impact profile, credentials context, and reporting requirements. Scope is a technical boundary, not a legal authorization record. The operator is responsible for ensuring the legal basis and permission to assess.

## Lifecycle
1. Engagement setup and target intake.
2. External reconnaissance and asset discovery.
3. Vulnerability research and applicability correlation.
4. PoC discovery/engineering and diagnostic validation.
5. Initial access assessment.
6. Internal reconnaissance within current technical boundaries.
7. Privilege-escalation research.
8. Persistence exposure and defensive visibility assessment.
9. Post-exploitation research with data-access/collection distinctions.
10. Lateral movement and pivot research.
11. Cleanup and recovery.
12. Evidence-linked reporting and retest planning.

These stages are not automatic success transitions. A candidate weakness does not imply diagnostic confirmation; diagnostic confirmation does not imply code execution; code execution does not imply a persistent session; a session does not imply privilege escalation or lateral movement.

## Evidence and coverage
For each phase, record objective, method, target, prerequisites, exact test coverage, observations, artifacts, parser/tool versions, limitations, and next evidence gaps. Track negative and inconclusive checks as coverage records, not as proof of absence.

## APTT workflow
One Project can contain multiple Engagements; one Engagement can contain many targets/assets and access contexts. Keep evidence, scope, task policy, and finding status engagement-scoped. The deterministic Core derives follow-up steps from evidence gaps; Manual/Assisted/Automated modes control orchestration but never grant permissions.

## Exit criteria
Close an assessment only after documenting completed and uncompleted objectives, unresolved gaps, findings and confidence, evidence provenance, cleanup attempts/results, residual artifacts, and limitations. A report should distinguish verified remediation from recommendations.
