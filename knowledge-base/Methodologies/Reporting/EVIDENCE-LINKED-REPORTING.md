---
kb_id: aptt.methodology.evidence-linked-reporting
title: Evidence-linked security assessment reporting
category: Methodologies/Reporting
tags: [reporting, evidence, findings, coverage]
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

# Evidence-linked security assessment reporting

## Report structure
Include executive summary, objective/scope/methodology, dates and limitations, asset coverage, findings, evidence, risk/severity rationale, remediation, validation/retest state, activity timeline, and cleanup/recovery status.

## Finding record
Each finding should contain a stable ID, title, affected asset/component, observed condition, prerequisites, reproducible steps, exact evidence references, impact, confidence, CVE/CWE/CVSS data where justified, false-positive considerations, remediation, and lifecycle history.

## Evidence linkage
Link claims to immutable artifacts and normalized observations. Record source/tool/version, collection time, target context, task lineage, hashes, and parser warnings. A screenshot or summary without a source reference is weak evidence. Redact secrets and personal data in report views while preserving the original artifact under access controls.

## Coverage and limitations
State which hosts, ports, protocols, endpoints, roles, test cases, and time windows were examined. Disclose unreachable assets, filtered paths, missing credentials, unavailable tools/sources, partial parsing, and tests not performed. Do not imply that an untested area passed.

## State distinctions
Separate scanner-reported, analyst-confirmed, diagnostic-confirmed, exploit-attempted, access-confirmed, impact-confirmed, fixed, and retested states. A recommendation is not a finding; a finding is not automatically a confirmed exploit.

## APTT report provenance
Preserve Engagement ID, Scope mode/policy version, operating mode, action/impact context, task/event lineage, KB article IDs/versions/hashes, and report snapshot version. Historical reports must not silently change when current finding status or KB content changes.
