# TUI assessment-stage navigator

## Purpose

The Assessment Stages view gives operators one entry point for the twelve APTT lifecycle areas. It is an index of independent assessment capabilities, not a mandatory wizard or a claim that every stage is implemented. An operator may start with reconnaissance, vulnerability research, or another compatible area when the required Engagement context and evidence exist.

## Access and interaction

- Open **Assessment Stages** from the TUI sidebar or Dashboard, or press `G`.
- Select any of the twelve rows to inspect its purpose, current implementation boundary, and registered Core operations.
- **Open stage workspace** routes to the closest existing workspace for that area. Every stage except Engagement Setup automatically reuses the active Engagement or prepares a stage-specific standalone assessment context; operators do not need to create Projects or Engagements manually.
- The standalone context uses the shared Project/Engagement models and preserves provenance. Its defaults are manual, low-impact, and unscoped. Scope, impact, and Stealth Strategy are operator-selected assessment settings and provenance, not product permission gates; APTT does not block an operator-selected workflow on those settings. Technical adapter prerequisites and actual environment failures remain visible.
- Where Core operations are registered, select an operation and use **Open selected operation in Core Planner**. The same resolved context is reused. Operation details expose required operator inputs, required evidence categories, compatible assessment profiles, action category, and expected evidence outputs before planning.
- The Stage Hub shows the selected stage's persisted campaign status and visit count, and offers explicit Start / Complete / Skip controls plus recent transition history. The Campaign Discovery snapshot summarizes all twelve persisted stage states alongside shared Engagement task, finding, and evidence counts. Quick links open Tasks, Findings, Assets & Evidence, Tools, and Reports without losing the active context. The Campaign discovery workspace adds an engagement-wide read-only asset coverage view with confirmed/hypothesis relationships, per-asset operation candidates and explicit evidence gaps; selecting a candidate opens the matching Core Planner operation without creating a Task.
- Stages without registered operations disable the Planner action and explain the missing capability. Their related workspace is for reviewing existing evidence or guidance only.

The selected stage is stored on the Engagement in PostgreSQL and mirrored in the per-user Workspace Context. TUI and CLI Shell restore the database-backed selection on startup; opening another stage updates both stores, while switching Project/Engagement changes the local selection and restores the destination Engagement's own active stage. Existing schema-v1 local context files remain readable and are upgraded on the next save. Per-stage progress is independent from selection: stages begin as `not_started`, and the operator explicitly starts, completes, or skips them. Reopening a completed/skipped stage records a revisit and increments its visit count. Every transition is retained in append-only history. No phase ordering or automatic tool execution is imposed. CLI Shell also offers `aptt manual [stage_id]` (or `manual` inside an existing Shell) for a read-only operator workflow: APTT builds a Core plan, previews the adapter's exact command with the current Scope mode, assessment profile, and Stealth Strategy, and never starts a process. After independent execution, `manual submit` imports stdout by file or paste plus optional stderr, persists the report and asset/finding Evidence records, and displays the report's follow-up recommendations. TUI provides `Preview manual command` and `Import operator output` from Core Planner, using the same assessment importer.

## Stage progress commands

The regular CLI and CLI Shell share the same Core storage transitions:

```text
aptt stages progress [--engagement-id ID] [--json]
aptt stages history [stage_id] [--engagement-id ID] [--json]
aptt stages start <stage_id> [--reason TEXT]
aptt stages complete <stage_id> [--reason TEXT]
aptt stages skip <stage_id> [--reason TEXT]
```

The Shell also accepts the shorter `stage progress`, `stage history`, `stage start`, `stage complete`, and `stage skip` forms. Repeated `start` on an already active stage is idempotent. Completing a stage that was never started is rejected. Reopening a completed or skipped stage creates a `reopened` event rather than erasing prior history.

## Stage routing and verified boundaries

| # | Stage | Workspace | Registered operations | Current boundary |
|---:|---|---|---|---|
| 1 | Engagement Setup | Engagements | — | Guided Project/Engagement setup, profile, Scope, impact and campaign context. |
| 2 | External Reconnaissance | Analyze | `network.service_inventory`, `network.subdomain_enumeration`, `network.dns_resolution`, `web.endpoint_inventory`, `source.sbom_import` | Passive discovery, DNS inventory, scanner import/analysis and bounded Nmap execution exist; broad discovery coverage remains incomplete. |
| 3 | Vulnerability Research | Findings | `source.dependency_review`, `source.code_review`, `vulnerability.finding_review`, `web.vulnerability_scan` | Source review, finding triage and selected web scanning exist; NVD/CPE, OSV package advisories, CISA KEV, supported Red Hat CSAF VEX, and persistent CWE hypotheses exist; broad applicability, CWE-first coverage and validation remain incomplete. |
| 4 | PoC Engineering | PoC Workspace | `poc.engineering_review` | Local PoC authoring, immutable revisions, provenance and non-executing static validation exist; public discovery, generation and repair remain incomplete. |
| 5 | Initial Access | Tasks | `access.initial_access_readiness` | Evidence-backed readiness review exists; exploit execution adapters and confirmed Access Context/session workflows are not implemented. |
| 6 | Internal Reconnaissance | Container & Kubernetes | `internal.environment_review`, `kubernetes.inventory_import`, `kubernetes.audit_import`, `kubernetes.rbac_path_review`, `kubernetes.workload_snapshot_import`, `kubernetes.workload_change_review` | Kubernetes inventory/RBAC/audit/workload analysis and internal environment review exist; general session-bound discovery remains incomplete. |
| 7 | Privilege Escalation Research | Container & Kubernetes | `privilege_escalation.path_review`, `kubernetes.rbac_path_review` | Candidate privilege paths and selected Kubernetes RBAC analysis exist; host-specific verification workflows remain incomplete. |
| 8 | Persistence Research | Assets & Evidence | `persistence.research_review` | Evidence-based persistence research exists; mechanism execution and restoration workflows are not implemented. |
| 9 | Post-Exploitation Research | Assets & Evidence | `post_exploitation.evidence_review` | Evidence review exists; session-bound post-exploitation actions are not implemented. |
| 10 | Lateral Movement & Pivot Research | Assets & Evidence | `lateral_movement.path_review` | Candidate path research exists; validated pivot execution is not implemented. |
| 11 | Cleanup & Recovery | Tasks | `cleanup.recovery_review` | Recovery review exists; cleanup execution, restoration and independent verification remain incomplete. |
| 12 | Reporting | Reports & History | `report.evidence_synthesis` | Evidence synthesis and engagement-linked reports exist; full lifecycle coverage reporting remains in progress. |

## Planner and execution boundaries

The menu lists operations returned by the shared Core operation registry. The CLI Shell exposes the same independent entry points through `stage open <stage_id>` and `stages open <stage_id>`. Opening a stage restores or prepares its standalone Engagement context; `back` returns to the global Shell context without discarding the selected Project/Engagement. Inside a stage, `operations`, `plan`, `run`, `task`, `activity`, `history`, `results`, `findings`, `status`, `watch`, `guide`, and `discovery show` expose the registered workflow. In PoC Engineering, `poc context` previews the independently sourced CVE/CWE context associated with a Finding. `operations configure [operation_id]` opens the mapped Worker-backed tool profile; `config` edits local workspace preferences, while `settings` edits assessment profile, operating mode, impact, Scope and Stealth Strategy. The Shell supplies the active Engagement for supported nested commands while preserving explicit overrides. Live completion offers full IDs for supported Project, Engagement, Task, Operation, Plan, Finding, Recommendation, Asset, Relationship, Attack Path Claim, Evidence, Artifact, PoC, report, Kubernetes-analysis, CVE and CWE arguments; Task/Operation suggestions are stage-aware where applicable. It selects operations and Tasks through guided pickers where available rather than requiring operators to type UUIDs or JSON flags. Selecting an operation opens the existing Core Planner; it does not run a scanner, exploit, or other tool. The Planner resolves required operator inputs and trusted evidence, reports missing prerequisites, and evaluates assessment profile and execution-impact compatibility. A saved plan is distinct from a Task. Task creation, operator start/approval, Worker dispatch, and result verification remain separate transitions.

Engagement Setup is the campaign entry point rather than a Core operation. A registered review operation does not imply that the underlying action is executable: readiness, evidence review and path analysis remain distinct from exploit execution, session control, pivoting, persistence changes or cleanup execution.

## Acceptance and maintenance

- Keep all twelve stable stage identifiers and their display order aligned with [the lifecycle specification](stage-specifications.md).
- Derive available operations from the Core registry and test the stage-to-operation mapping.
- Keep maturity notes aligned with the [source inventory](source-inventory.md) and [implementation audit](../implementation-audit.md).
- Preserve arbitrary entry; do not require a completed previous stage.
- Keep navigation presentation-only and reuse shared Core/application services.
- Add a regression test whenever a stage gains or loses an operation or a related workspace changes.
- Update the README readiness percentage only when verified implementation criteria change. A navigation entry alone is not a completed lifecycle capability.


## Task Manager shortcuts

After a ready Worker-backed plan is handed off with `stage <stage_id> task`, the CLI Shell can manage Tasks without UUID entry: `task list`, `task start`, `task approve`, `task cancel` and `task retry`. These actions select Tasks by number or unique target/name in the active Engagement. Starting and approving are explicit operator actions; they do not occur during planning or Task creation.
