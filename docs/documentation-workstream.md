# APTT documentation map and maintenance status

**Last synchronized:** 2026-12-30  
**Source baseline:** `main` at `463074892ebb021a57b72935b19a25b79d10d3b6`  
**CI qualification:** [run 52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579) — 2,032 tests passed; Ruff, PostgreSQL schema/migrations, Windows Installer, Fuzz Smoke and container build passed.

## Purpose

This document tracks the operator-facing and contributor-facing documentation set. It is an index and maintenance checklist, not a second product specification. The [roadmap](roadmap.md) owns product requirements, milestone scope, acceptance criteria and delivery order. The [current-state audit](current-state-audit.md) owns the latest implementation claims and readiness evidence.

## Canonical documentation

| Document | Authority / scope | Maintenance status |
|---|---|---|
| [Documentation map](README.md) | Entry point and source-of-truth hierarchy | Current |
| [Project README](../README.md) | User-facing overview, installation entry point, weighted readiness summary | Current |
| [Roadmap](roadmap.md) | Product definition, milestone criteria, target lifecycle and delivery order | Normative; historical snapshots retained |
| [Current-state audit](current-state-audit.md) | Source-verified implementation, gaps, CI and weighted readiness reference | Current |
| [Architecture](architecture.md) | Runtime, shared Core, persistence, trust and integration boundaries | Current |
| [CLI installation](cli-installation.md) | Linux/macOS/Windows installation and update procedures | Current |
| [CLI UX specification](cli-ux-spec.md) | Required operator interaction model and UX acceptance gates | Normative target |
| [CLI UX coverage](cli-ux-coverage.md) | Explicit CLI vs interactive Shell/TUI capability inventory | Current snapshot; dated history retained |
| [Worker operations](worker-operations.md) | Queue, leases, adapters, output, cancellation and recovery | Current |
| [PoC Engine specification](poc-engine-spec.md) | PoC source/revision, generation, validation, execution and lineage | Current |
| [PostgreSQL operations](postgresql-operations.md) | Backup, restore and database operations | Current |
| [PostgreSQL migration](postgresql-migration.md) | Runtime database policy and legacy import | Current |
| [Kali smoke test](testing-kali.md) | Operator-run deployment and workflow qualification | Current with manual qualification caveat |
| [Scanner formats](scanner-formats.md) | Supported import formats and parser limits | Current |
| [Input modes](input-modes.md) | Files, stdin, paste and API input | Current |
| [Knowledge Base guide](knowledge-base.md) | Offline KB commands, metadata and content boundaries | Current; desktop integration deferred |
| [Open WebUI integration](open-webui.md) | Optional local API integration | Current |
| [Data sources](data-sources.md) | External intelligence source boundaries | Current |
| [CWE Intelligence](cwe-intelligence.md) | Persistent CWE hypothesis and Planner workflow | Current |
| [Fuzzing](fuzzing.md) | Property-based and coverage-guided test strategy | Current |
| [GUI design specification](gui-design-spec.md) | Deferred desktop target design only | Normative future target; no implementation before Core gates |
| [Implementation audit](implementation-audit.md) | Chronological engineering history | Historical archive; do not use as current status |

## Lifecycle documentation

| Document | Purpose |
|---|---|
| [Lifecycle overview](lifecycle/README.md) | Twelve independent assessment capability areas and shared invariants |
| [Stage specifications](lifecycle/stage-specifications.md) | Inputs, outputs, workflow, boundaries and acceptance expectations |
| [Source inventory](lifecycle/source-inventory.md) | Source/test evidence by lifecycle stage |
| [Requirements traceability](lifecycle/traceability.md) | Stage-to-service/milestone/test mapping |
| [Milestone reconciliation](lifecycle/milestone-reconciliation.md) | Lifecycle areas vs engineering milestones |
| [Consistency audit](lifecycle/documentation-audit.md) | Terminology, authority and maintenance rules |
| [Stage navigation](lifecycle/operator-stage-navigation.md) | Stage Hub and arbitrary-entry behavior |

## Retired or intentionally absent material

- `docs/gui-preview.md` has been removed. Its download and launch instructions described a GUI preview that is no longer part of the supported product path; GUI builds and publishing are intentionally disabled until standalone APTT completion.
- Historical implementation entries remain in `implementation-audit.md`; they are retained for chronology, not treated as current status.
- No separate SQLite runtime guide is maintained. PostgreSQL is the only supported runtime database; SQLite is supported only as a one-time legacy import source.
- No GUI installation or build guide is maintained while GUI delivery is deferred.

## Status vocabulary

- **Current:** checked against source and current CI or operational evidence.
- **Normative target:** defines required future behavior, not an implementation claim.
- **Historical archive:** retained for traceability; current status is elsewhere.
- **Manual qualification pending:** automated checks pass, but a physical terminal or clean deployment check remains operator work.

## Update rules

1. Update implementation claims only after inspecting source, persistence contracts, tests and CI.
2. Update the current-state audit first when a material implementation boundary changes.
3. Keep the README and roadmap readiness tables synchronized only after a substantial, evidence-backed reassessment; documentation-only edits do not increase readiness.
4. Keep lifecycle names/order, CVE/CWE separation, PoC result states, and the distinction between catalog/import/planning/execution/session support consistent.
5. Retain dated implementation history, but label it historical and link to the current-state audit.
6. Validate relative Markdown links after moving or deleting documentation.
7. Keep operator commands and repository documentation in English; TUI localization is a separate product surface.
