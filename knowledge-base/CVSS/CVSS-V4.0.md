---
kb_id: aptt.cvss.v4
title: CVSS v4.0 scoring and interpretation
category: CVSS
tags: [cvss, severity, scoring, risk]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: CVSS v4.0 Specification Document
    publisher: FIRST
    url: https://www.first.org/cvss/v4.0/specification-document
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: CVSS v4.0 User Guide
    publisher: FIRST
    url: https://www.first.org/cvss/v4.0/user-guide
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# CVSS v4.0 scoring and interpretation

## Purpose
CVSS is an open framework for describing vulnerability characteristics and communicating technical severity. It does not determine whether an asset is affected, whether exploitation is feasible in the current engagement, or the business risk by itself.

## Metric groups
CVSS v4.0 defines:
- **Base:** intrinsic exploitability and impact characteristics of the vulnerability.
- **Threat:** time-varying threat context, including Exploit Maturity.
- **Environmental:** context-specific requirements and modified metrics for the consumer's environment.
- **Supplemental:** additional context such as Safety, Automatable, Recovery, Value Density, Vulnerability Response Effort, and Provider Urgency; these do not alter the final score.

The Base metrics include Attack Vector, Attack Complexity, Attack Requirements, Privileges Required, User Interaction, and impacts to the vulnerable and subsequent systems. Preserve the vector string with every score.

## Score nomenclature
Use FIRST nomenclature to communicate which metric groups contributed:
- CVSS-B: Base
- CVSS-BT: Base + Threat
- CVSS-BE: Base + Environmental
- CVSS-BTE: Base + Threat + Environmental

A numerical score without its version and vector is incomplete reporting. Identify the score provider (vendor, CNA, NVD, or analyst) and whether it is Base-only or includes Threat/Environmental metrics.

## Analyst workflow
1. Confirm the CVE/weakness and vulnerability scenario being scored.
2. Separate the vulnerable system from subsequent systems.
3. Determine each Base metric from the documented vulnerability mechanics, not the convenience of the observed target.
4. Use Threat metrics only with current evidence and record its date/source.
5. Apply Environmental metrics only with explicit environment facts and business context.
6. Preserve vector, score, nomenclature, scoring version, rationale, analyst, and date.
7. Re-score when material vulnerability or threat context changes.

## APTT rules
- A vendor/NVD score is an imported source value, not an APTT-generated assessment.
- An analyst-calculated score must be labelled as such and include vector and rationale.
- APTT may calculate a provisional score only when the necessary vulnerability mechanics are sufficiently established; unknown metrics remain disclosed.
- Do not use CVSS as a substitute for asset criticality, exposure, compensating controls, exploit validation, or business impact.
- Never infer a successful exploit or confirmed impact from a high score.

## Version compatibility
Do not silently convert CVSS v3.1 values/vectors into v4.0. Preserve original scoring version and source. If comparing versions, show them separately with the reason for the comparison.
