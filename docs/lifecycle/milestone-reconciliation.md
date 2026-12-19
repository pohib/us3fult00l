# Lifecycle and development milestone reconciliation

The twelve lifecycle areas describe assessment work. Milestones 0–8 describe engineering delivery. They are not the same sequence, and milestone completion does not imply that an assessment stage is complete. The product roadmap is authoritative for scope, acceptance criteria and delivery order.

| Milestone | Roadmap purpose | Lifecycle contribution | Boundary |
|---|---|---|---|
| M0 — Standalone foundation | Runtime, persistence, workspace, task and policy foundations | All areas | Foundation is not end-to-end lifecycle completion |
| M1 — Reliable intelligence collection | External/vendor intelligence ingestion | 02, 03 and later evidence inputs | Source ingestion is not applicability confirmation |
| M2 — Evidence-based correlation | Identity, provenance, normalization, correlation | All areas | Correlation does not prove execution or access |
| M3 — PoC and exploit intelligence | PoC references and engineering | 03, 04, 05 | Public discovery is not a complete PoC Engine |
| M4 — Research workspace | Analyst research, findings, evidence review and planning | 01, 03–10, 12 | Screens must use shared Core services |
| M5 — Scanner and asset coverage | Domain and asset ingestion/analysis | 02, 06, 07, 09, 10 | Import/analysis differs from execution |
| M6 — Usability and integrations | CLI, integration contracts, adapters and execution | All areas | Catalog or prepared command is not an adapter |
| M7 — Guided follow-up reconnaissance | Bounded deterministic evidence-gap planning | Primarily 02 and selected supported domains | Limited to roadmap acceptance criteria |
| M8 — Optional local LLM integration | Optional assisted-research client layer | Potentially assists any area | Last and optional; Core remains deterministic |

Operations depend on concrete foundations, not milestone labels. Internal reconnaissance needs trusted Access Context, evidence provenance, destination Scope evaluation and an appropriate collector. If a foundation is absent, report the missing prerequisite. Reports may be generated at any point and must disclose missing coverage.

The roadmap's strategic order is **M7 → remaining required M0–M6 work in dependency-aware order → standalone platform completion, including native GUI migration and autonomous desktop delivery → optional M8**. This does not authorize expanding M7 against missing foundations. Required Core, persistence, policy, CLI/headless parity, integration tests and recovery gates precede broad GUI migration. The existing PySide6 shell is transitional and receives critical maintenance only until those gates are met. M8 must not become a Core prerequisite or own Scope, evidence ownership, deterministic plans or task verification.

When milestone scope changes, update the roadmap first, then this mapping and the stage traceability matrix. Do not silently convert a lifecycle requirement into a milestone or claim that a milestone closes a lifecycle area without stage-specific acceptance evidence.


## Current implementation snapshot

For the source-verified status of the current branch, including the M7 boundary, five executable Worker integrations, lifecycle maturity, CLI/TUI gaps and latest CI result, see [the current-state audit](../current-state-audit.md). The audit does not replace the milestone checklist in [the roadmap](../roadmap.md); use the roadmap's checked/unchecked acceptance criteria to determine milestone completion. As of the 2026-12-20 source audit, M7 has 29 checked and 80 unchecked acceptance items. Campaign Discovery now composes existing Discovery, Classification, Attack Surface, Domain Workflow and Planner foundations into a read-only snapshot exposed through CLI/TUI; PoC context preserves independent CVE/CWE provenance. Evidence-driven iterative collection/update, full CVE/CWE PoC generation/validation, recommendation-to-Task queueing, and persistent campaign routing/resume remain incomplete, so M7 must not be marked complete. CVE/CWE Intelligence remains partially implemented and is extended in place; broader M1–M3 CVE source/correlation breadth follows M7 unless a concrete M7 dependency is demonstrated. APTT's scanner-first strategy integrates specialist SAST/SCA/DAST tools and does not require a general-purpose in-house SAST engine.
