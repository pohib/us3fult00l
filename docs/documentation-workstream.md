# APTT lifecycle documentation plan and status

## Purpose

This document describes the scope, structure, and progress of the product documentation for APTT's assessment lifecycle. It is a documentation planning artifact for project contributors and maintainers. The product definition and development milestones remain authoritative in [the roadmap](roadmap.md); this document tracks the lifecycle specifications being produced from those requirements.

## Scope

The documentation consolidates the twelve assessment lifecycle areas into a consistent, implementation-aware reference. It does not redefine the product lifecycle, create new development milestones, or imply that a documented capability is already implemented.

The lifecycle stages are:

1. Engagement Setup
2. External Reconnaissance
3. Vulnerability Research
4. PoC Engineering
5. Initial Access
6. Internal Reconnaissance
7. Privilege Escalation Research
8. Persistence Research
9. Post-Exploitation Research
10. Lateral Movement & Pivot Research
11. Cleanup & Recovery
12. Reporting

Stages are capability areas, not a mandatory linear sequence. An assessment may begin at any stage when its prerequisites, scope, evidence, and operational context are available. The lifecycle model is separate from the numbered development milestones.

## Documentation structure

| Document | Subject | Status |
|---|---|---|
| [Lifecycle source inventory](lifecycle/source-inventory.md) | Existing product requirements, implementation references, and stage-by-stage audit | Complete |
| [Lifecycle overview](lifecycle/README.md) | Lifecycle model, stage relationships, arbitrary entry, shared contracts, and invariants | Planned |
| [Engagement Setup](lifecycle/01-engagement-setup.md) | Engagement context, objectives, scope, policy, and operating profile | Planned |
| [External Reconnaissance](lifecycle/02-external-reconnaissance.md) | External asset and service discovery | Planned |
| [Vulnerability Research](lifecycle/03-vulnerability-research.md) | CVE/CWE research, applicability, evidence, and prioritization | Planned |
| [PoC Engineering](lifecycle/04-poc-engineering.md) | PoC discovery, analysis, authoring, validation, and provenance | Planned |
| [Initial Access](lifecycle/05-initial-access.md) | Controlled validation of initial-access hypotheses and access-state tracking | Planned |
| [Internal Reconnaissance](lifecycle/06-internal-reconnaissance.md) | Internal environment discovery from an established access context | Planned |
| [Privilege Escalation Research](lifecycle/07-privilege-escalation-research.md) | Privilege-boundary analysis and validation | Planned |
| [Persistence Research](lifecycle/08-persistence-research.md) | Persistence exposure assessment and artifact tracking | Planned |
| [Post-Exploitation Research](lifecycle/09-post-exploitation-research.md) | Bounded post-access assessment and impact evidence | Planned |
| [Lateral Movement & Pivot Research](lifecycle/10-lateral-movement-pivot-research.md) | Movement paths, pivots, scope checks, and route provenance | Planned |
| [Cleanup & Recovery](lifecycle/11-cleanup-recovery.md) | Cleanup obligations, recovery, and residual-state verification | Planned |
| [Reporting](lifecycle/12-reporting.md) | Evidence-linked reporting and coverage disclosure | Planned |
| [Requirements traceability](lifecycle/traceability.md) | Requirement-to-stage, milestone, implementation, interface, and test mapping | Planned |
| [PoC Engine specification](poc-engine-spec.md) | Detailed subsystem specification for PoC workflows | Planned |

## Specification requirements

Each stage specification will describe:

- Purpose, scope, and explicit non-goals.
- Entry conditions, prerequisites, and valid independent-entry scenarios.
- Required inputs and accepted formats.
- Core operations and operator workflows.
- Outputs and domain records created or updated.
- Evidence requirements, provenance, confidence, and relationships.
- State transitions, including partial, failed, and unknown outcomes.
- Planner prerequisites, evidence gaps, recommendations, and cross-stage handoffs.
- Scope, operating mode, impact profile, stealth strategy, and policy interactions where relevant.
- Tool capability families and integration maturity: catalog, import, analysis, command preparation, execution, and session support.
- Failure modes, retries, cancellation, recovery, and audit events.
- Presentation through shared application services in CLI, TUI, GUI, and API.
- Positive, negative, boundary, and cross-interface test expectations.
- Objective acceptance criteria.

## Implementation status vocabulary

Implementation status is assigned to individual requirements, not to an entire lifecycle stage.

- **Documented target** — required by the product definition; implementation is not established by the available audit.
- **Implemented and verified** — source implementation and relevant tests or CI evidence support the claim.
- **Partially implemented** — a limited subset exists; the supported boundary is stated.
- **Not implemented** — the relevant implementation surface was inspected and the capability was not found.
- **Unknown / not audited** — available source or test evidence is insufficient to decide.

A navigation item, policy enum, tool catalog entry, knowledge-base article, or roadmap checkbox is not by itself proof of executable functionality. The [source inventory](lifecycle/source-inventory.md) records the evidence and limitations behind the initial assessment.

## Documentation progress

| Work item | Status | Result / next deliverable |
|---|---|---|
| DOC-01 — Lifecycle source inventory | Complete | [Source inventory](lifecycle/source-inventory.md) covers all twelve stages and records implementation boundaries |
| DOC-02 — Lifecycle overview | In progress | Define the lifecycle model, arbitrary entry, shared contracts, invariants, and stage handoffs |
| DOC-03 — Stage specifications 01–12 | Planned | Complete all twelve stage documents |
| DOC-04 — PoC Engine specification | Planned | Specify the complete PoC subsystem and its execution boundary |
| DOC-05 — Shared Core contracts | Planned | Define domain ownership, relationships, and state semantics |
| DOC-06 — Requirements traceability | Planned | Map requirements to milestones, services, interfaces, tests, and status |
| DOC-07 — Milestone and dependency reconciliation | Planned | Identify prerequisite gaps without equating milestones and lifecycle stages |
| DOC-08 — Documentation consistency audit | Planned | Reconcile terminology, links, architecture, UX specifications, and readiness claims |

### Current documentation focus

**DOC-02 — Lifecycle overview.** The next document is `docs/lifecycle/README.md`. It will define the twelve-stage model, independent entry conditions, shared domain concepts, lifecycle-wide evidence and state invariants, cross-stage handoffs, and non-one-to-one relationships with development milestones.

## Canonical project references

- [Product definition and development roadmap](roadmap.md)
- [Architecture and current implementation boundaries](architecture.md)
- [CLI/TUI interaction specification](cli-ux-spec.md)
- [CLI/TUI feature coverage](cli-ux-coverage.md)
- [GUI design specification](gui-design-spec.md)
- [Lifecycle source inventory](lifecycle/source-inventory.md)
