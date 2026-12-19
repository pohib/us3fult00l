# Lifecycle documentation status

## Purpose

This contributor-facing index tracks APTT's public product and engineering documentation for the assessment lifecycle. Product requirements remain governed by the [roadmap](roadmap.md); current runtime boundaries by [architecture](architecture.md) and the [source inventory](lifecycle/source-inventory.md).

## Deliverables

| Document | Scope | Status |
|---|---|---|
| [Source inventory](lifecycle/source-inventory.md) | Bounded source audit across all areas | Complete |
| [Lifecycle overview](lifecycle/README.md) | Domain model, arbitrary entry, invariants and handoffs | Complete |
| [Stage specifications](lifecycle/stage-specifications.md) | All twelve operator workflows and acceptance criteria | Complete |
| [PoC Engine](poc-engine-spec.md) | Discovery, analysis, generation, authoring, validation, repair and result contracts | Complete |
| [Requirements traceability](lifecycle/traceability.md) | Stage-to-Core/milestone/interface/test mapping | Complete |
| [Milestone reconciliation](lifecycle/milestone-reconciliation.md) | Lifecycle and development delivery dependencies | Complete |
| [Consistency audit](lifecycle/documentation-audit.md) | Terminology, source hierarchy, readiness and maintenance | Complete |
| [TUI stage navigation](lifecycle/operator-stage-navigation.md) | Twelve-stage menu behavior, arbitrary entry, workspace routing and current capability boundaries | Complete |

The twelve areas are Engagement Setup; External Reconnaissance; Vulnerability Research; PoC Engineering; Initial Access; Internal Reconnaissance; Privilege Escalation Research; Persistence Research; Post-Exploitation Research; Lateral Movement & Pivot Research; Cleanup & Recovery; Reporting. They are assessment capabilities, not a mandatory sequence or development milestones. Entry is valid wherever prerequisites and evidence exist.

## Latest synchronization status (2026-12-19)

The current-state audit, source inventory, data-source matrix, stage navigation, lifecycle traceability and CLI UX coverage are synchronized against the current Shell grammar and existing CVE/CWE implementations. The Roadmap remains the source of truth for open M7 acceptance criteria; historical implementation-audit entries are retained as chronology and are not current status claims.

## Specification standard

Each stage specification defines purpose, boundaries, entry conditions, operator workflow, inputs/outputs, evidence and policy constraints, current implementation status, and acceptance tests. The documents distinguish product targets from audited implementation and do not imply that described workflows are executable.

## Status vocabulary

- **Implemented and verified:** relevant source and tests/CI support the specific capability.
- **Partially implemented:** a limited subset exists; supported boundary is stated.
- **Documented target:** implementation is not established.
- **Not implemented:** inspected surface does not contain the capability.
- **Unknown / not audited:** evidence is insufficient.

Status applies to individual requirements, not whole stages. A menu entry, enum, knowledge-base article or catalog record is not proof of executable functionality.
