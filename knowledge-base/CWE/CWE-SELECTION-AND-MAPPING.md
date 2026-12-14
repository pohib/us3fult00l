---
kb_id: aptt.cwe.selection-mapping
title: Selecting and mapping CWE weakness identifiers
category: CWE
tags: [cwe, weakness, taxonomy, mapping]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: About CWE
    publisher: MITRE
    url: https://cwe.mitre.org/about/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: CWE Mapping and Navigation Guidance
    publisher: MITRE
    url: https://cwe.mitre.org/documents/cwe_usage/mapping_navigation.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: CWE Frequently Asked Questions
    publisher: MITRE
    url: https://cwe.mitre.org/about/faq
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Selecting and mapping CWE weakness identifiers

## CWE versus CVE
CWE describes a type of weakness in software, firmware, hardware, or a service component. A CVE describes a specific publicly disclosed vulnerability instance. A weakness can contribute to multiple vulnerabilities; one vulnerability may involve multiple weaknesses. Do not substitute CWE for CVE.

## Mapping workflow
1. Describe the observed root cause in implementation/design terms.
2. Determine whether the evidence shows a weakness or only an impact/symptom.
3. Search the official CWE List and inspect the candidate's summary, extended description, relationships, examples, and mapping notes.
4. Prefer the lowest abstraction level that accurately covers the evidence; do not choose a specific child when the evidence supports only a broad parent.
5. Do not map to a View. Avoid mapping to a Category where a concrete weakness entry is appropriate.
6. Review parent/child and related relationships; names alone are not sufficient.
7. Record mapping rationale and confidence. If no suitable CWE exists, state that rather than forcing a match.

## Examples of reasoning
- A database error response alone does not establish SQL injection or a specific CWE. Evidence must show attacker-controlled input influencing query structure or execution.
- A missing object-level authorization check may support an authorization weakness classification only when the relevant request, identity, object ownership, and unauthorized access are demonstrated.
- A reflected string alone does not establish XSS; determine whether it is interpreted as executable content in the relevant browser context.

## Taxonomy version and mapping provenance

The current reviewed APTT mapping baseline is **MITRE CWE List 5.0**. The official release is published at https://cwe.mitre.org/data/ and older releases remain available in the MITRE archive. APTT must not silently relabel scanner-supplied classifications: retain a scanner-declared CWE List version when present, leave it unknown when the scanner does not declare one, and record the reviewed baseline version for APTT deterministic mappings.

The CWE List version identifies the taxonomy snapshot, not the version of APTT's deterministic mapping rules. Those are separate provenance dimensions and must not be conflated.

## APTT integration
Store CWE ID, official name, CWE List version, evidence references, mapping rationale, and confidence separately from CVE, CVSS, and finding status. Keep the source version because the CWE list evolves. An automated mapping is a hypothesis until evidence and analyst review support it.
