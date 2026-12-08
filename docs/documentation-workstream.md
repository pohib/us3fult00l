# APTT documentation workstream — continuation state

**Purpose:** make documentation work resumable across conversations. This file is the canonical cursor for the documentation workstream; `docs/roadmap.md` remains the canonical product definition and milestone roadmap.

## Operator command

When the operator says **"продолжай работу по документации"**, **"продолжай документацию"**, or an equivalent request:

1. Read this file first, then inspect the linked/current sections of `docs/roadmap.md` and any source documents named by the active task.
2. Check the current `main` revision and working implementation before making claims about what exists. The last conversation's state is a hint, not proof.
3. Resume from **Current cursor** below. Do not ask what to do next unless a genuine product decision is blocked.
4. Complete a coherent documentation unit in the current turn where practical. Do not stop at a plan when the actual documentation can be written.
5. Update this file's cursor, checklist, change log, and `docs/roadmap.md` progress section in the same documentation change.
6. Commit the documentation changes, verify the resulting commit, and report exact files, completed work, remaining work, and any verification performed. Never claim CI passed unless a relevant run actually passed.

This continuation command means **documentation work only**. Do not silently switch to implementation, TUI redesign, UX-CLI work, or code refactoring. If documentation reveals a code defect or missing capability, record it in the traceability matrix/backlog and continue documenting unless the operator explicitly changes the task.

## Non-negotiable project context

- Product name: **APTT (Automated Penetration Testing Toolkit)**. Do not reintroduce VRE as the product name.
- The product has **12 canonical assessment lifecycle stages**, in the exact order below. Do not substitute a generic six-phase pentest model:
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
- A lifecycle stage is a product capability area, not a development Milestone. Do not map them one-to-one.
- An operator may enter at any lifecycle stage when its prerequisites and required evidence/context are available. Do not force a linear run through all twelve stages.
- APTT is built around a shared deterministic Core. CLI, Textual TUI, GUI, and optional API are clients of shared application services; do not specify duplicate business logic per interface.
- LLM is optional and must not be a prerequisite for Core planning, evidence correlation, or ordinary operation.
- Keep hypotheses, recommendations, queued tasks, attempted actions, observed results, diagnostic confirmation, actual access, and confirmed impact distinct.
- Preserve Scope/policy enforcement, evidence provenance, auditability, immutable history where specified, and honest unknown/partial states.
- Do not claim a tool is executable merely because it appears in the capability catalog.
- PoC Engine is a major subsystem, not a text-generation shortcut. It must cover public PoC discovery/analysis, Diagnostic PoC generation, Exploit PoC generation, user-authored/imported PoCs, validation, error diagnosis/repair, versioning, provenance, usage guidance, and CVSS workflow. Keep generation distinct from execution and preserve the documented operator-warning/policy model; do not invent extra approval gates.
- Do not start OWASP ZAP knowledge-base population as part of this workstream. It remains deferred until the APTT work is complete.

## Canonical sources

| Source | Authority |
|---|---|
| `docs/roadmap.md` | Product definition, 12-stage lifecycle, milestones, delivery state, requirements and progress |
| `docs/architecture.md` | Current implemented architecture and explicit future-component boundaries |
| `docs/cli-ux-spec.md`, `docs/cli-ux-coverage.md` | CLI/TUI behavior and command coverage |
| `docs/gui-design-spec.md` | GUI design and interaction requirements |
| `knowledge-base/` | Domain and tool knowledge; not a substitute for product architecture |
| Source code, tests, CI runs | Evidence of implementation; documentation checkboxes alone do not prove implementation |

If two documents conflict, do not silently choose one. Record the conflict, identify which document describes current implementation versus target design, and reconcile them explicitly.

## Documentation quality rules

For every lifecycle-stage specification, cover at minimum:

- Purpose, scope, and explicit non-goals.
- Entry conditions and valid arbitrary-entry scenarios.
- Required inputs and accepted input formats.
- Core operations and operator workflows.
- Outputs and domain entities created or updated.
- Evidence requirements, provenance, confidence, and relationships.
- State transitions and terminal/partial/unknown outcomes.
- Planner prerequisites, evidence gaps, recommendations, and handoff to other stages.
- Scope, operating mode, impact profile, stealth strategy, and policy interactions where relevant.
- Tool capability families and integration maturity (catalog, import, analysis, command preparation, execution, session support).
- Failure modes, retries, cancellation, recovery, and audit events.
- CLI/TUI/GUI/API presentation through shared services.
- Positive, negative, boundary, and cross-interface tests.
- Acceptance criteria that can be objectively verified.

Do not fabricate implementation status, CI evidence, standards, tool support, or URLs. Label target requirements separately from current implementation. Preserve existing terminology and enum values unless a deliberate, documented migration is approved.

## Current cursor

**Workstream:** Consolidated product documentation and requirements traceability.

**Current task:** Create the canonical 12-stage lifecycle specification and map each stage to the existing product definition and milestones without changing the agreed lifecycle.

**Next concrete action:** Inspect the complete lifecycle-related sections in `docs/roadmap.md`, `docs/architecture.md`, and the relevant knowledge-base workflows. Create `docs/lifecycle/` with:
- `README.md` — lifecycle overview, stage map, arbitrary entry, shared contracts.
- One specification per stage, named with stable numbered prefixes (`01-engagement-setup.md` through `12-reporting.md`).
- `traceability.md` — requirement-to-milestone/component/interface/test/status matrix.

Start with a source inventory and mark each statement as **documented target**, **implemented and verified**, **partially implemented**, **not implemented**, or **unknown/not audited**. Do not infer completion from a navigation entry, catalog record, roadmap checkbox, or old conversation alone.

**Do not jump ahead to PoC-only documentation and leave the other eleven stages as headings.** The lifecycle overview and all twelve stage specifications must be structurally complete; then deepen PoC Engine as its own subsystem specification.

## Ordered backlog

- [ ] **DOC-01 — Lifecycle source inventory:** collect canonical requirements, current implementation references, contradictions, and source links for all twelve stages.
- [ ] **DOC-02 — Lifecycle overview:** define the twelve-stage model, arbitrary entry, stage relationships, shared entities, and lifecycle-wide invariants.
- [ ] **DOC-03 — Stage specifications 01–12:** create complete, consistent specifications for all stages using the quality rules above.
- [ ] **DOC-04 — PoC Engine specification:** detail discovery, analysis, diagnostic/exploit generation, user PoCs, validation, repair, CVSS, versioning, execution boundary, and evidence lineage.
- [ ] **DOC-05 — Shared Core contracts:** define ownership and lifecycle of assets, evidence, findings, recommendations, plans, tasks, access contexts, sessions, attack paths, cleanup artifacts, audit events, and reports.
- [ ] **DOC-06 — Requirements traceability:** map every requirement to milestones, code/service boundaries, interface surfaces, tests, and status.
- [ ] **DOC-07 — Milestone/dependency reconciliation:** identify missing prerequisites and sequencing constraints; do not invent new Milestones or equate them with lifecycle stages.
- [ ] **DOC-08 — Documentation consistency audit:** reconcile roadmap, architecture, GUI/CLI specs, knowledge-base references, links, terms, and readiness claims.

## Status vocabulary

Use these exact labels consistently:

- **Documented target** — required by the product specification; implementation not established.
- **Implemented and verified** — source implementation exists and relevant tests/CI or other explicit verification support the claim.
- **Partially implemented** — a limited subset exists; state exactly what is and is not covered.
- **Not implemented** — inspected implementation provides no support for the requirement.
- **Unknown / not audited** — insufficient source or test evidence to decide.

A requirement can be documented even when implementation status is unknown. Never turn unknown into not implemented without inspecting the relevant source.

## Progress log

| Date | Commit / reference | Work completed | Next action |
|---|---|---|---|
| 2026-12-09 | Created with documentation continuation setup | Added this resumable workstream, canonical lifecycle invariants, backlog, and continuation procedure; linked it from roadmap and README. | DOC-01: inventory lifecycle sources and implementation evidence. |

## Per-turn handoff template

At the end of each documentation work session, update this file with:

- **Completed:** exact sections/files and substantive content added.
- **Verified:** source files, tests, CI run IDs, or links actually checked.
- **Decisions:** decisions made and their source; unresolved questions remain explicit.
- **Blocked:** concrete missing information or external dependency, if any.
- **Current cursor:** one precise next action.
- **Backlog:** check only objectively completed tasks; split partially completed tasks.
