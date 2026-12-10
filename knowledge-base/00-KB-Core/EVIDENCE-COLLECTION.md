---
kb_id: aptt.core.evidence-collection
title: Evidence collection, provenance, and integrity
category: 00-KB-Core
tags: [evidence, provenance, artifacts, integrity]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: NIST SP 800-115
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/115/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: NIST SP 800-86
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/86/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Evidence collection, provenance, and integrity

## Evidence classes
Raw artifact: original scanner file, command output, packet capture, HTTP exchange, log export, screenshot, or imported document. Normalized observation: structured host/service/identity/configuration/event parsed from an artifact. Derived assertion: correlation supported by observations. Hypothesis: candidate explanation requiring validation. Analyst decision: human-reviewed status with actor/time/rationale. Validation evidence: targeted diagnostic output. Access evidence: proof of a specific access context or privilege transition; a finding alone never proves a shell/session.

## Provenance
Preserve, where available: Project/Engagement IDs; target/asset IDs; exact host/protocol/port/URL; collection time/timezone; collector/tool/version; source/method; filename/media type/size; SHA-256; parser/version/schema; task/recommendation lineage; actor; redacted credential reference; Scope/action context; partial-collection limitations. Missing metadata stays unknown; never fabricate it.

## Collection workflow
1. Define the question evidence should answer.
2. Resolve target identity and Engagement.
3. Select the least intrusive suitable collection method.
4. Capture raw output before transformation.
5. Hash and store raw bytes; do not edit the original.
6. Parse with bounded, format-specific parsers.
7. Store normalized observations linked to source artifact/parser.
8. Record warnings, failures, unsupported fields, truncation, and coverage.
9. Correlate without discarding conflicting observations.
10. Store interpretation/confidence separately from source facts.

## Quality and negative evidence
Assess relevance, authenticity, completeness, reproducibility, specificity, freshness, and independence. Two parsers reading one artifact are not independent corroboration. "Not observed" differs from "confirmed absent". No result may mean filtered, unreachable, unsupported, unauthenticated, rate-limited, or not tested. Record tested protocols/ports/time/vantage point and limitations.

## Integrity and APTT mapping
Keep raw artifacts immutable; normalized records are derivatives. Verify hashes on retrieval/export where supported. Record reparses, annotations, redactions, and status changes as new events/versions. Redact secrets in rendered views without silently altering originals. Evidence views expose artifact identity/hash/size/type/source/task/time/parser state and normalized observations. Findings and recommendations link exact evidence IDs; reports preserve links and coverage gaps.

NIST SP 800-115 and SP 800-86 provide assessment/evidence context. Describe APTT's actual schema from implementation, not by extrapolating from these publications.
