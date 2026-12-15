# TUI assessment-stage navigator

## Purpose

The Assessment Stages view gives operators one entry point for the twelve APTT lifecycle areas. It is an index of independent assessment capabilities, not a mandatory wizard or a claim that every stage is implemented. An operator may start with reconnaissance, vulnerability research, or another compatible area when the required Engagement context and evidence exist.

## Access and interaction

- Open **Assessment Stages** from the TUI sidebar or Dashboard, or press `G`.
- Select any of the twelve rows to inspect its purpose, current implementation boundary, and registered Core operations.
- **Open stage workspace** routes to the closest existing workspace for that area. Every stage except Engagement Setup automatically reuses the active Engagement or prepares a stage-specific standalone assessment context; operators do not need to create Projects or Engagements manually.
- The standalone context uses the shared Project/Engagement models and preserves provenance. Its defaults are manual, low-impact, and unscoped; unscoped mode is not authorization and does not bypass Scope, impact, approval, or Worker gates.
- Where Core operations are registered, select an operation and use **Open selected operation in Core Planner**. The same resolved context is reused.
- Stages without registered operations disable the Planner action and explain the missing capability. Their related workspace is for reviewing existing evidence or guidance only.

The navigator does not change the Engagement's persisted lifecycle entry point. It also does not impose phase ordering or silently create tasks.

## Stage routing and verified boundaries

| # | Stage | Workspace | Registered operations | Current boundary |
|---:|---|---|---|---|
| 1 | Engagement Setup | Engagements | — | Project/Engagement setup and policy foundations are partial. |
| 2 | External Reconnaissance | Analyze | `network.service_inventory`, `web.endpoint_inventory`, `source.sbom_import` | Scanner import/analysis and bounded Nmap execution exist; broad discovery adapters remain incomplete. |
| 3 | Vulnerability Research | Findings | `source.dependency_review`, `source.code_review` | CVE and selected advisory research exist; complete CWE-first workflows and broad coverage remain incomplete. |
| 4 | PoC Engineering | Knowledge Base | — | Public PoC references and guidance exist. PoC authoring, immutable revisions, validation, repair, and execution/result lineage are not implemented. |
| 5 | Initial Access | Tasks | — | Task Manager is generic; exploit execution adapters and confirmed Access Context/session workflows are not implemented. |
| 6 | Internal Reconnaissance | Container & Kubernetes | `kubernetes.inventory_import`, `kubernetes.audit_import`, `kubernetes.rbac_path_review`, `kubernetes.workload_snapshot_import`, `kubernetes.workload_change_review` | Kubernetes inventory and selected RBAC/audit/workload analysis exist; general session-bound internal discovery is incomplete. |
| 7 | Privilege Escalation Research | Container & Kubernetes | `kubernetes.rbac_path_review` | Selected Kubernetes RBAC privilege-path analysis exists; general host privilege-escalation workflows are incomplete. |
| 8 | Persistence Research | Assets & Evidence | — | No dedicated persistence assessment workflow. |
| 9 | Post-Exploitation Research | Assets & Evidence | — | No session-bound post-exploitation workflow. |
| 10 | Lateral Movement & Pivot Research | Assets & Evidence | — | No validated lateral-movement or pivot workflow. |
| 11 | Cleanup & Recovery | Tasks | — | Task history exists; cleanup obligations, restoration execution, and verification are not implemented. |
| 12 | Reporting | Reports & History | — | Engagement-linked reports/history exist; lifecycle-wide coverage reporting remains in progress. |

## Planner and execution boundaries

The menu lists only operations returned by the shared Core operation registry. Selecting one opens the existing Core Planner; it does not run a scanner, exploit, or other tool. The Planner resolves required operator inputs and trusted evidence, reports missing prerequisites, and evaluates assessment profile and execution-impact compatibility. A saved plan is still distinct from a Task. Task creation, operator start/approval, Worker dispatch, and result verification remain separate transitions and retain the normal Scope, impact, audit, and policy checks.

An empty operation list is intentional when a dedicated workflow is not implemented. Opening a related screen does not promote that stage to implemented status. For example, the PoC Engineering destination currently provides knowledge-base guidance only; it is not a PoC editor or validation lab.

## Acceptance and maintenance

- Keep all twelve stable stage identifiers and their display order aligned with [the lifecycle specification](stage-specifications.md).
- Derive available operations from the Core registry and test the stage-to-operation mapping.
- Keep maturity notes aligned with the [source inventory](source-inventory.md) and [implementation audit](../implementation-audit.md).
- Preserve arbitrary entry; do not require a completed previous stage.
- Keep navigation presentation-only and reuse shared Core/application services.
- Add a regression test whenever a stage gains or loses an operation or a related workspace changes.
- Update the README readiness percentage only when verified implementation criteria change. A navigation entry alone is not a completed lifecycle capability.
