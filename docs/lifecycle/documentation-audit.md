# Lifecycle documentation consistency audit

## Canonical terminology

| Term | Meaning | Avoid |
|---|---|---|
| Project | Durable grouping of related campaigns | Treating it as one pentest |
| Engagement | One campaign with its own objectives, Scope, policy, tasks and evidence | Reusing another campaign's authorization |
| Target | Operator-supplied starting reference or scope object | Calling every discovered asset authorized |
| Asset | Normalized discovered entity with provenance | Treating an IP/banner as fully identified |
| Evidence | Attributed observation or immutable artifact | Treating assumption as evidence |
| Finding | Evidence-supported claim with status/confidence | Promoting every scanner alert |
| Recommendation | Proposed next action/evidence gap | Calling it a queued task |
| Operation plan | Deterministic prerequisite/candidate-work projection | Calling it dispatched work |
| Task | Persisted unit with policy and execution lifecycle | Equating creation with execution |
| Attempt | One execution try with its own artifacts/result | Collapsing retries into one success |
| Diagnostic confirmation | Defined signal supporting a narrow hypothesis | Calling it execution or access |
| Access Context | Confirmed access at asset/identity/privilege/vantage | Inferring a shell from an attempt |
| Session | Live/recoverable interaction tied to Access Context | Using it as synonym for any task |
| Candidate attack edge | Hypothesized relationship or transition | Reporting a confirmed path |
| Cleanup obligation | Tracked restoration/verification requirement | Assuming cancellation means rollback |

## Consistency rules

1. Keep the twelve lifecycle names and order identical across overview, stage specifications, traceability and roadmap.
2. Keep lifecycle areas separate from development and UX-CLI milestones.
3. Keep Project and Engagement separate; campaign-specific records are Engagement-bound.
4. Keep Assessment Profile, Operating Mode, Scope Mode, Execution-Impact Profile and Stealth Strategy independent.
5. Unscoped changes target allowlist behavior only; it does not disable action policy, impact limits, approvals or operator responsibility.
6. Keep CVE (specific vulnerability record) and CWE (weakness class) distinct.
7. Keep PoC discovery, analysis, generation, validation and execution separate. Syntax validity does not prove exploitability.
8. Distinguish tool catalog, import, analysis, command preparation, execution and session support.
9. Core Planner is deterministic. LLM is optional and cannot own policy or authoritative state.
10. Reports may be partial at any point and must disclose gaps and unknowns.

## Source-of-truth hierarchy

- [Roadmap](../roadmap.md): product definition, milestone scope, acceptance criteria and delivery order.
- [Architecture](../architecture.md): current architecture and runtime boundaries.
- [Source inventory](source-inventory.md): bounded audit of implementation evidence.
- [Lifecycle overview and stage specifications](README.md): target workflows and shared invariants.
- [Traceability](traceability.md): requirement-to-service/milestone/test mapping.
- [CLI/TUI specification](../cli-ux-spec.md) and [coverage](../cli-ux-coverage.md): interface requirements and current coverage.
- [PoC Engine](../poc-engine-spec.md): subsystem requirements.

The source inventory records partial implementation for Projects/Engagements, Scope, assets/evidence, research/correlation, deterministic planning, task orchestration, tool catalog, reports, CLI/TUI and API. As of 2026-12-30, the Worker has five bounded scanner integrations (Nmap, Subfinder, HTTPX, dnsx and Nuclei) plus the `poc_operator` adapter for explicitly acknowledged Finding-linked PoC Tasks. The PoC Engine supports reviewed GitHub source import, operator-editable revisions, deterministic diagnostic and Finding-guided template generation, static validation, local execution and Worker-queued execution. Execution is not sandboxed; broader vulnerability-specific proof logic, applicability ranking and dependency/runtime validation remain incomplete. Access/session management and complete post-access, persistence, lateral movement and cleanup lifecycles remain targets or incomplete foundations.

Do not state all lifecycle areas are implemented. CLI/TUI navigation is not complete workflow parity. A catalog entry is not proof of installation or execution. PoC execution is not a sandbox or confirmed Access Context. Report generation is not proof of full coverage.

## Maintenance checklist

- [ ] Verify relative links after document moves.
- [ ] Keep stage names, order and status vocabulary synchronized.
- [ ] Update source inventory when implementation/test evidence changes.
- [ ] Update traceability with exact source and test references.
- [ ] Review CLI/TUI coverage after interface changes.
- [ ] Review architecture after runtime, persistence, policy or integration changes.
- [ ] Recalculate readiness only under roadmap scoring rules.
