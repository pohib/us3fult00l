# Assessment lifecycle

For current implementation status, use the [current-state audit](../current-state-audit.md) and [source inventory](source-inventory.md). This document defines the target domain model, not a claim that every lifecycle area is operational.

APTT defines twelve connected assessment capability areas. They are not a mandatory linear wizard, a state machine, or development milestones. An engagement may enter any compatible area when the required context, evidence, and prerequisites exist. Operators may revisit areas as evidence changes.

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

Detailed workflows and acceptance criteria are in [stage specifications](stage-specifications.md). The interactive twelve-stage menu and its current routing boundaries are described in the [TUI stage navigator guide](operator-stage-navigation.md). The [source inventory](source-inventory.md) records current implementation evidence; the [traceability matrix](traceability.md) maps requirements to Core services, milestones, interfaces, and tests.

## Domain model

- **Workspace:** local preferences, integrations, and project catalog; not an authorization boundary.
- **Project:** durable grouping for an organization, product, or environment.
- **Engagement:** one assessment campaign; owns objectives, profile, operating mode, Scope, impact settings, policy history, tasks, findings, and campaign evidence.
- **Target:** operator-supplied starting reference or scope object; not automatically authorized.
- **Asset:** normalized discovered entity. Shared identity does not merge evidence, authorization, findings, or access state between engagements.
- **Evidence:** attributed observation/artifact with source, time, subject, integrity metadata, and lineage.
- **Finding:** evidence-supported claim with status, confidence, rationale, and supporting/contradicting evidence.
- **Recommendation:** proposed next action or evidence gap, not a task.
- **Operation plan:** deterministic projection of prerequisites, available evidence, assumptions, and candidate work; not dispatched work.
- **Task:** persisted unit of work with policy decisions, approval state, attempts, events, and artifacts.
- **PoC revision:** versioned test artifact with source provenance, validation, and execution history.
- **Access Context:** confirmed access at an asset, identity, privilege level, and vantage. An exploit attempt is not an Access Context.
- **Session:** live or recoverable interaction associated with an Access Context.
- **Attack path:** evidence-supported graph of assets, identities, trust edges, and access transitions; candidate edges differ from confirmed edges.
- **Cleanup obligation:** restoration or verification requirement created by assessment activity.
- **Report:** assessment snapshot with explicit coverage and evidence references.

## Lifecycle-wide invariants

1. Campaign-specific records and operations are bound to an explicit Engagement.
2. Scope enforcement belongs at the shared Core boundary, not only in the UI; revalidate before execution.
3. Assessment profile, operating mode, Scope mode, impact profile, and Stealth Strategy are independent. None grants permission.
4. Preserve source, acquisition time, parser/collector identity, target binding, integrity metadata, and transformations. A hash is not a recoverable source copy.
5. A banner, scanner alert, research match, public PoC, plan, task, or exploit attempt does not prove vulnerability, execution, access, or impact.
6. Keep recommendation, plan, queued task, attempted action, observed result, diagnostic confirmation, code execution, callback, confirmed access, and impact as distinct states.
7. Missing, contradictory, stale, or unsupported evidence remains unknown.
8. Persistent transitions carry actor/source, timestamp, and reason where applicable, with immutable event or revision history.
9. Retries, cancellation, timeouts, rate limits, concurrency, and recovery are explicit. Cancellation does not prove rollback.
10. Reports may be produced at any point and disclose unassessed areas, missing evidence, unsupported integrations, and incomplete cleanup.

## Entry and handoff

An entry request identifies Engagement, operation, target/asset context, objective, available evidence, and requested impact. Core resolves prerequisites and ownership, reports missing inputs, and explains eligibility. No Recon-first assumption is permitted.

A handoff is a set of typed records and references, not an implied success transition. The receiving operation revalidates ownership, freshness, target binding, policy, and evidence requirements.

## Tool capability maturity

Expose catalog metadata, import/parser support, analysis, command preparation, execution adapter, and session support as distinct capabilities. Listing a tool or preparing a command does not mean APTT installed or executed it. The audited Worker execution boundary is bounded Nmap only.

## Architecture and delivery

The deterministic Core owns domain decisions, evidence resolution, policy, task contracts, and report data. CLI, TUI, GUI, and API are clients of shared services. Lifecycle areas and development milestones have many-to-many dependencies; see [traceability](traceability.md) and [milestone reconciliation](milestone-reconciliation.md).
