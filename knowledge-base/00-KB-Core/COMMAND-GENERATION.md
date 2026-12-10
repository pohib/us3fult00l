---
kb_id: aptt.core.command-generation
title: Deterministic command and follow-up generation
category: 00-KB-Core
tags: [core, planner, commands, evidence-gaps, adapters]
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
  - title: MITRE ATT&CK
    publisher: MITRE
    url: https://attack.mitre.org/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Deterministic command and follow-up generation

APTT Core—not an LLM—identifies missing information, selects a justified next check, constructs a concrete command/task proposal, and reassesses after each result. Planning is an evidence-driven process over persistent Engagement state, not a generic command dump.

## Inputs
Engagement objective/profile/mode/Scope mode/impact profile; targets and assets; services, versions, OS and identity observations; raw artifacts and normalized evidence; findings and CVE/CWE hypotheses; prior tasks/events/recommendation statuses; access contexts; tool capability manifests and exact execution profiles. Never silently mix evidence or policy from another Engagement.

## Deterministic pipeline
1. Resolve one explicit Engagement and target context; ask if ambiguous.
2. Normalize evidence while preserving raw artifacts, timestamps, parser provenance, and hashes.
3. Link observations, assets, services, identities, findings, tasks, and source records.
4. Identify missing prerequisites for relevant assessment questions.
5. Form hypotheses with supporting, contradicting, and missing evidence.
6. Select a capability by domain, action, platform, input format, and exact execution profile.
7. Construct arguments from validated typed values; never interpolate untrusted output as shell syntax.
8. Apply current Scope, action/impact policy, approval, time/rate/resource, credential, and emergency-stop controls.
9. Present objective, rationale, target, command/profile, prerequisites, expected evidence, impact, limitations, maturity, and approval state.
10. Execute only through a supported Worker/adapter profile with execution-boundary revalidation.
11. Preserve raw output/artifacts, parse results, update evidence/task state, and run gap analysis again.
12. Deduplicate per Engagement without erasing analyst status; preserve KB ID/version/hash used.

## Operating modes
Manual proposes work and requires explicit task start. Assisted prepares ordered tasks and requires configured approval where applicable. Automated may execute only eligible work under existing policy and pauses for missing inputs, ambiguity, denial, approvals, or limits. Mode never grants permission. Unscoped skips only target allowlist matching.

## Command rules
Bind exact target and parameter types from validated records; prefer argument-vector execution; identify the shell for operator commands; bound time/rate/concurrency/output; use options supported by the relevant tool version. Do not turn reconnaissance gaps into exploit attempts by default. A KB example is not an executable adapter; catalog presence does not imply binary installation or execution support.

## Required recommendation metadata
Stable ID; Engagement/target/asset IDs; objective; evidence references; rationale; missing data; capability and maturity; exact execution profile if implemented; parameters/command; prerequisites; expected evidence; impact; Scope/action context; approval; deduplication key; status; next action; KB IDs/versions/hashes.

## State discipline
Keep proposed, awaiting operator, awaiting approval, queued, running, succeeded, failed, cancelled, inconclusive, diagnostic-confirmed, exploit-attempted, access-confirmed, and impact-confirmed distinct. Use only states implemented by the domain model.

## Example
TCP/443 is open but product/version is unknown. The gap is service identity, not "find CVEs". Propose bounded service/TLS metadata collection only when a matching profile exists. Preserve raw response, protocol, certificate, fingerprint, tool version, and timestamp. A banner may be proxied or misleading; it does not prove CVE applicability.

Core planning works without Ollama, Open WebUI, remote agents, or any LLM. Optional LLM output is advisory and cannot mutate findings or bypass Core validation.
