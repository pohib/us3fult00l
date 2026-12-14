---
kb_id: aptt.mitre.attack.technique-mapping
title: Mapping assessment evidence to MITRE ATT&CK
category: MITRE/ATT-CK
tags: [mitre, attack, tactics, techniques, coverage, evidence]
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
---

# Mapping assessment evidence to MITRE ATT&CK

## Purpose
ATT&CK is a knowledge base of adversary tactics and techniques based on observed behavior. In APTT, use it to contextualize observed behaviors, organize coverage, and communicate plausible attack paths. It is not a vulnerability taxonomy, exploit catalogue, authorization model, or proof that an adversary performed a technique.

## Mapping workflow
1. Describe the observed behavior in neutral terms before selecting a technique.
2. Identify the platform/domain and relevant ATT&CK matrix (Enterprise, Mobile, or ICS) and record the matrix version/retrieval date.
3. Search technique and sub-technique descriptions, prerequisites, data sources, and platform applicability.
4. Map only the behavior supported by evidence. Do not map a scanner command to an adversary technique merely because the tool name appears in ATT&CK.
5. Record the evidence artifact, timestamp, asset, identity/context, technique ID, mapping rationale, confidence, and alternative explanations.
6. Separate observed, inferred, simulated, and merely relevant techniques.
7. Revisit mappings when evidence or ATT&CK content changes.

## Tactic, technique, sub-technique
Tactics describe an adversary's goal ("why"); techniques describe behavior used to achieve it ("how"); sub-techniques provide more specific variants. A single event can relate to multiple techniques, but avoid duplicate mappings without distinct evidence. Software, groups, campaigns, and mitigations are separate ATT&CK object types and should not be conflated.

## Evidence quality
Strong mapping examples include a verified process execution with relevant command-line evidence, an authenticated lateral movement event with source/destination identity context, or a confirmed persistence artifact. Weak evidence includes a port being open, a vulnerability scanner signature, an unverified alert, or a tool being installed. Record collection gaps and telemetry limitations; absence of an event is not proof the behavior did not occur.

## Coverage analysis
Use coverage to identify which behaviors can be detected or assessed, not as a score of overall security. Distinguish:
- technique applicable to the environment;
- technique assessed/tested;
- technique observed in evidence;
- detection implemented and validated;
- mitigation present and validated.
A test coverage matrix must include source telemetry, data quality, time window, platform, and confidence. Do not claim detection coverage from a policy document alone.

## APTT integration and maturity
APTT can attach ATT&CK IDs to evidence-linked findings, timeline events, recommendations, and reports. The mapping is analyst-reviewed metadata; it must not automatically raise finding severity or assert compromise. The Core Planner may use a curated mapping to suggest missing evidence, but deterministic command generation remains based on evidence gaps and registered tool capabilities. No native ATT&CK data synchronization is implied by this article.

## Related material
- [CAPEC attack patterns](../CAPEC/CAPEC-ATTACK-PATTERNS.md)
- [D3FEND defensive mapping](../D3FEND/D3FEND-DEFENSIVE-MAPPING.md)
- [Evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
