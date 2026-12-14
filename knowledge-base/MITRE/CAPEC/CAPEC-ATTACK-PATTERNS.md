---
kb_id: aptt.mitre.capec.attack-patterns
title: Using CAPEC attack patterns in vulnerability assessment
category: MITRE/CAPEC
tags: [capec, attack-patterns, weakness, cwe, threat-model]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Common Attack Pattern Enumeration and Classification
    publisher: MITRE
    url: https://capec.mitre.org/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Using CAPEC attack patterns in vulnerability assessment

## Purpose and distinctions
CAPEC describes common methods adversaries use to exploit weaknesses in applications and systems. It supports threat modeling, test design, and explanation of attack mechanics. CAPEC is not a CVE database and does not establish that a specific target is vulnerable. Keep the relationships distinct: CWE describes a weakness class, CAPEC describes an attack pattern, CVE identifies a specific publicly catalogued vulnerability, and ATT&CK describes adversary behavior.

## Selecting a pattern
1. Start from an observed weakness, trust boundary, asset, or threat scenario.
2. Search CAPEC by mechanism and prerequisites, not only by a broad label.
3. Review the pattern's execution flow, required resources, skills, consequences, mitigations, and related weaknesses.
4. Check whether the pattern applies to the target architecture and actual input/control path.
5. Derive a test hypothesis and define a safe, bounded validation method.
6. Record the CAPEC ID/version, rationale, prerequisites, evidence, and confidence.

## Turning a pattern into a test
A CAPEC pattern can inform test cases, but its flow must be adapted to the application's actual architecture. Specify preconditions, attacker-controlled input, trust boundary, expected security property, observable result, and cleanup. Avoid copying a generic pattern into a finding without proving the target-specific condition. If the test would modify data, access another user's information, or affect availability, evaluate the action against the engagement's technical policy before execution.

## Evidence and reporting
Record the specific behavior and artifact that support the pattern, not just its identifier. Link relevant CWE only where a weakness is supported. Add a CVE only when a specific catalogued vulnerability is established. Use ATT&CK separately when describing adversary behavior or detection context. A CAPEC association is explanatory context, not a severity multiplier or exploitability verdict.

## APTT integration and maturity
APTT can store CAPEC IDs as curated references on findings, test cases, and threat-model notes. A future mapping service must preserve CAPEC release/version and source provenance and must not infer exploitability from taxonomy relationships alone. No automated CAPEC synchronization is claimed here.

## Related material
- [ATT&CK technique mapping](../ATT-CK/ATTACK-TECHNIQUE-MAPPING.md)
- [CWE mapping](../../CWE/CWE-SELECTION-AND-MAPPING.md)
