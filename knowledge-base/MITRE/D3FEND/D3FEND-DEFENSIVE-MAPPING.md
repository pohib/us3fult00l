---
kb_id: aptt.mitre.d3fend.defensive-mapping
title: Using MITRE D3FEND for defensive control mapping
category: MITRE/D3FEND
tags: [d3fend, defensive-techniques, countermeasures, detection, mitigation]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: D3FEND ontology resources
    publisher: MITRE
    url: https://d3fend.mitre.org/resources/ontology/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: D3FEND version information
    publisher: MITRE
    url: https://d3fend.mitre.org/version/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Using MITRE D3FEND for defensive control mapping

## Purpose
D3FEND is a knowledge graph/ontology of defensive techniques and their relationships to offensive techniques and digital artifacts. Use it to organize defensive recommendations and explain which observable or preventable properties a control addresses. It is not a compliance standard, product certification, or proof that a control is deployed effectively.

## Mapping procedure
1. Identify the offensive behavior or artifact supported by assessment evidence.
2. Select the D3FEND ontology release and record its version/hash or retrieval date.
3. Search for defensive techniques and inspect definitions, artifacts, and relationships in the ontology.
4. Confirm the technique is applicable to the target platform and architecture.
5. Translate the technique into a concrete control objective, owner, deployment boundary, and verification method.
6. Record whether the control is proposed, configured, operational, or empirically validated.

## Avoiding overclaim
A relationship in an ontology is a research lead, not a guaranteed one-to-one mitigation. One defensive technique may cover only part of an attack path; several controls may be required. A deployed control can be bypassed, misconfigured, or lack telemetry. Validate configuration and operation separately, and describe residual risk.

## Evidence and reporting
Preserve ontology version, technique identifiers, mapping rationale, affected assets, control evidence, test method, and residual limitations. Do not claim "mitigated" solely because a control name appears in a policy or product inventory. Distinguish prevention, detection, response, and recovery outcomes.

## APTT integration and maturity
APTT can link a finding or recommendation to D3FEND references as defensive context. The reference does not automatically close a finding or alter its severity. Any future import should preserve ontology version and source hash so mappings remain reproducible.

## Related material
- [ATT&CK technique mapping](../ATT-CK/ATTACK-TECHNIQUE-MAPPING.md)
- [Evidence-linked reporting](../../Methodologies/Reporting/EVIDENCE-LINKED-REPORTING.md)
