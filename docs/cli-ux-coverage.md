# CLI UX feature coverage inventory

Snapshot: 2026-12-30 (Stage Hub PoC Workbench, local and Worker-queued PoC execution, bounded capture and credential redaction)  
Audited source: `main` at `463074892ebb021a57b72935b19a25b79d10d3b6`; CI run [52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579) passed 2,032 tests and all required non-GUI jobs. GUI build/publish remains intentionally skipped.

## Audit method

The inventory counts every top-level argparse command family and every registered nested subcommand in the explicit CLI. A capability is considered available in the interactive workspace only when an operator can reach it through a guided workflow without manually composing the corresponding explicit command. Merely having a menu, a tool catalog entry, or a Core/storage function does not count as workflow coverage.

The explicit CLI declares **25 top-level command families and 95 nested subcommands** (120 parser entry points including the roots). Interactive coverage is assessed at both command-family and argument level: every registered asset subcommand and its parser arguments are checked against guided TUI controls, Core service calls, and regression tests. Worker execution and API serving remain explicit operational commands rather than assessment workspaces.

## Explicit CLI inventory and interactive status

| Command family | Explicit CLI capabilities | Interactive workspace status |
|---|---|---|
| `kb` | `categories`, `search`, `show`, `sources`, `validate` | Guided Knowledge Base workspace: category browsing, ranked search with optional category/tag filters, article display by result or ID/path, source provenance inspection, and corpus validation |
| `analyze` | Parse/import scanner output; format selection; paste mode; enrichment controls; report output/history controls | Guided workspace: file or multiline paste input, scanner-format selection, active-Engagement association, enrichment and local-history controls, text/JSON rendering, and exclusive-create JSON export; export remains available with history storage disabled |
| `history` | `list`, `show`, `compare` | Guided Report History: recent reports, active-Engagement/global filtering, report details with optional full JSON, and two-report comparison across hosts, services, findings, components, component research, and vulnerability candidates |
| `timeline` | Engagement event timeline | Guided workspace: recent events, details, adjustable limit |
| `findings` | `list`, details, `set-status`, immutable `events` history | Guided workspace |
| `recommendations` | `list`, details, engagement-scoped `set-status` | Guided workspace |
| `operations` | `list`, `plan`, `history`, `handoff`, `handoffs`, `task-results`, `review-artifact`, `reviews` | Native Textual Core Planner: operation discovery, operation-specific lifecycle entry points, validated input collection, engagement-scoped selection of saved network/web/SBOM/source-code/Kubernetes evidence, trusted integrity/ownership/context resolution, missing-prerequisite/provider and forward-candidate explanations, plan preview/persistence/history/details with SHA-256, tool selection, non-executing Task handoff, integrity-checked Task results, artifact accept/reject with allowed evidence categories, immutable review history |
| `tools` | `list`, `status`, `options`, `configure`, `preview`, `presets list/save/use/delete` | Native Textual catalog with search across name/ID/domain/action/platform/import formats and explicit adapter capability details. Nmap supports nine discovery profiles for IP, CIDR, and DNS hostname targets; hostname addresses are pinned and retained as provenance artifacts. Its shared schema editor exposes service/version detection, NSE, ports, T0–T5 timing, retries, ARP discovery, host timeout, probe delay, packet-rate cap, source port, and JSON-array additional argv tokens. Additional tokens are passed directly without shell expansion and cannot add positional targets or replace APTT-managed output arguments. Named user presets can be saved, listed, activated, and deleted through CLI and TUI; schema v1 profiles migrate without losing active values. The same validated profile is reused by adapter execution, Worker, CLI preview, and TUI editor. Subfinder, HTTPX, dnsx, and Nuclei retain their dedicated Task preparation flows; other catalog entries are not presented as executable. |
| `stages` | `list`, `open`, `progress`, `history`, `start`, `complete`, `skip` | Guided Stage Hub: all twelve lifecycle areas, explicit progress transitions, durable per-Engagement status/history, and JSON output; stage selection is restored from PostgreSQL across clients |
| `context` | `show`, `use`, `clear` | Guided: current context display, searchable Project and Engagement selection, Project-only selection, and clear; uses the shared `WorkspaceContextService.select` validation and persistence path |
| `campaign` | `start`, `open`, `list` | Guided CLI Shell and TUI campaign setup/resume; active stage and per-stage progress are shared through PostgreSQL and visible in Campaign Discovery. `start` creates/reuses a Project then creates an Engagement; `open` resumes by exact name or interactive selection; `list` shows active campaigns. Scope policies and decisions remain operator-facing audit metadata, not execution gates. |
| `poc` | `create`, `list`, `show`, `revise`, `validate`, `start`, `run`, `result` | CLI Shell adds a guided PoC Workbench inside PoC-related stages: numbered selection for inspection/edit/run/queue/result, full revision and validation history, runtime/arguments/working-directory/optional-timeout configuration, explicit risk acknowledgement and reason, generated idempotency key, persisted process output and attempt-bound Evidence. `poc run` executes locally; `poc queue` dispatches a Finding-linked PoC to the Worker. Standalone PoCs remain usable without an Engagement and cannot be sent to the campaign Worker queue. Direct CLI commands remain available. |
| `recon` | `start` | Explicit legacy reconnaissance workflow queues the registered Subfinder and optional HTTPX tasks; new stage navigation uses the common Planner/Task lifecycle. |
| `manual` | optional stage ID | Read-only operator workflow in CLI Shell: choose or reuse the active Campaign/standalone Engagement, select a stage and operation, prepare the adapter's exact command, show current Scope/Unscoped, assessment profile, and Stealth Strategy, and never start a process. `manual submit` accepts stdout by file or paste plus optional stderr; the shared assessment importer persists the report, stderr provenance, asset/finding Evidence records, and next-step recommendations. TUI provides the same flow from Core Planner via `Preview manual command` and `Import operator output`. |
| `projects` | `create`, `list`, `show`, `set-status` | Guided: create, list, select, details, archive with confirmation and active-context cleanup |
| `engagements` | `create`, `report`, `set-stealth-strategy`, `stealth-history`, `list`, `show`, `set-status` | Guided: creation exposes objective and optional initial scope JSON (inline or `@file`), list/select, campaign setup, details, status changes with confirmation, and full Stealth Strategy create/edit coverage including scheduling windows, defender awareness, expected telemetry, detection objectives, stop conditions, recovery plan, and immutable history |
| `assets` | `add`, Docker/Kubernetes imports and analysis, `list`, `show`, `observations`, `link`, `links` | Guided: all 13 asset subcommands; asset and relationship provenance fields; Docker container/image imports with source-name/operator metadata; Kubernetes inventory/RBAC review and import; snapshot diff with optional timezone-bounded runtime and Audit Event correlation; full assessment preview or confirmed immutable persistence; filtered assessment history and integrity-checked detail |
| `tasks` | `create`, `list`, `show`, `transition`, `events`, `artifacts` | Guided: creation with generated/optional idempotency key and JSON-object validation, status-filtered task list, detail, operator-safe start/approve/cancel/retry transitions, immutable event history, artifact metadata and explicit path download with SHA-256/size verification plus overwrite confirmation; worker-owned dispatch/completion remain Worker-only |
| `paths` | `create`, `list`, `show`, `evaluate` | Guided Textual workspace: ordered relationship selection with endpoint continuity, undo-last-transition, duplicate/64-edge and create-time chain guards, declared impact objective, immutable claim creation, deterministic evaluation, edge blockers, and per-subject evidence history; evidence entry enforces succeeded in-scope Task plus immutable artifact/SHA-256 for validated outcomes; explicit CLI provides full claim lifecycle |
| `graph` | `show` — full engagement-scoped Attack Graph projection with asset/relationship/path evidence and evaluator states | Read-only Attack Graph workspace with node, edge and path selection, evidence provenance, and state filters |
| `evidence` | `add`, `list` | Guided append-only Evidence Records for assets, relationships, findings, and Attack Path claims; human-readable subject selection, evidence kind/outcome, source/version, actor, optional task/artifact/SHA-256 lineage, timestamp, context and supersession, plus engagement-wide history. The existing Attack Path form retains path-specific endpoint/impact binding. Backend enforces task ownership, succeeded-task state, Scope decision, artifact integrity and SHA-256 |
| `scope` | `set`, `show`, `history`, `evaluate`, `decisions` | Guided: explicit/unrestricted policy mode, multiple inclusion and exclusion rules with optional port/protocol constraints, multiple permitted actions, validity window, CLI-compatible policy JSON import with shared Core validation, author and change reason, immutable history; decision evaluation captures optional port/protocol, third-party state and Task association; decision history supports Task filter and limit |
| `worker` | Worker execution/operation controls and diagnostics | Guided: one-shot execution scoped to the active Engagement or explicitly across all active Engagements (including with no active context), with exact global-scope confirmation; continuous foreground service with Worker ID, polling interval, lease, concurrency and graceful stop; both reuse the shared `TaskWorker` and `WorkerConfig` |
| `serve` | Start the local HTTP API with host/port/log-level configuration and remote-bind safety gate | Guided: loopback/remote-bind safety checks, host/port/log-level selection, explicit START confirmation and graceful stop through the shared Uvicorn application |

The root-level `analyze` arguments are checked against the Analyze workspace controls by a parser-introspection regression test, including the input source, format, enrichment, persistence, Engagement context, output representation, and JSON destination. The asset argument-parity test similarly checks every positional and optional argument for all 13 asset subcommands. Worker and API serving retain explicit operational controls rather than being represented as ordinary assessment workflows. Future CLI argument additions must update the corresponding parity manifest and workflow tests in the same change.

## Current interactive workspace

Task Manager regression coverage uses the numbered choices displayed by the workspace for enum-backed prompts, including approval, third-party classification, and operator transition actions.

Implemented in `src/vre/cli/workspace.py`:

- Restore and display the active Project/Engagement context.
- Browse Projects; create a Project with an optional description; select an existing Project; switch the active Project/Engagement through searchable context selectors, including Project-only context.
- Browse Engagements in the active Project; create and select an Engagement.
- Guided Engagement setup for Assessment Profile (Black-box, Gray-box, White-box, Hybrid), Operating Mode, Scope Mode, Execution-Impact Profile, lifecycle entry point, and the current Stealth Strategy fields.
- Search the tool catalog by name/ID/domain/action/platform/import format and inspect declared integration/adapter capabilities.
- Manage Scope through a guided policy editor, current-policy view, immutable version history, target/action evaluation with optional port/protocol, third-party state and numbered Task association, plus Task-filtered/limited persisted decision history.
- Manage engagement assets through guided identity creation, observations and evidence-backed relationships; import Docker container/image and Kubernetes inventories from file or paste with source SHA-256, operator confirmation, warnings and Kubernetes RBAC review. Run temporal Kubernetes assessment across two snapshots and Audit Events, validate timezone-aware increasing capture windows before accepting source input, cancel without persistence, persist immutable history, and inspect integrity-checked results.
- Manage tasks through a guided Task Manager: creation always invokes persisted Scope/impact preflight, generated idempotency keys avoid routine UUID handling, status-filtered listing, operator transitions limited to valid human actions, and event/artifact metadata is inspectable.
- Review Findings and Recommendations, inspect details, and update supported lifecycle statuses.
- Browse the Engagement Timeline, inspect event details, and adjust the result limit.
- Use the native Textual Core Planner to discover operations at supported lifecycle entry points, collect required inputs, inspect missing prerequisites and trusted evidence, preview/save plans, inspect history and SHA-256 integrity, select a tool, hand off any integrity-verified saved plan without dispatch; plan status, scope and impact assessments remain advisory, inspect Task results, and semantically review artifacts with immutable review history.
- Browse the native Textual Tools catalog with searchable capability details; the declared Nmap profiles (connect TCP, SYN TCP, full TCP, OS detection, NSE, and UDP), Subfinder passive domain-enumeration adapter, HTTPX single-origin probe, dnsx single-domain record inventory, and Nuclei HTTP(S) vulnerability scan expose Task creation uses technical target validation; Scope and impact results are persisted as advisory metadata. Nuclei exposes a bounded single-target HTTP(S) vulnerability scan; JSONL results are normalized into the shared ResearchReport and canonical Engagement Findings lifecycle.
- Browse and search the offline Knowledge Base; inspect article content and source provenance; validate corpus metadata and local links.
- Analyze scanner output through a guided file/paste flow with format selection, optional enrichment, optional report persistence, and text/JSON display.
- Run the shared Worker for at most one task in the active Engagement or across all active Engagements after explicit global-scope and `RUN ONCE` confirmations; continuous Worker service mode is guided separately.
- Switch active context through searchable Project/Engagement selectors; clear the active context.

Important gaps even in these areas:

Remaining product and interaction gaps:

- Project duplication, templates, export/import and richer lifecycle operations are not part of the current explicit CLI command inventory; they remain separate workspace capabilities.
- Full editing of all campaign parameters after Engagement creation is not available. Setup covers the independent campaign dimensions and Stealth Strategy; the explicit CLI has more advanced structured editing options.
- The context selector is searchable, but there is no cross-tab unsaved-work warning. Current forms commit only after explicit confirmation, reducing but not eliminating the need for a future dirty-state contract.
- Scope policy editing supports guided rule construction and import of CLI-compatible policy JSON. Both paths use the same Core model, versioning, author attribution, change reason, and persistence service.
- Asset workflows use the same parsers, correlators, assessment functions, and persistence services as the explicit CLI. The guided interface now exposes source-name and created-by provenance, optional temporal/Audit Event correlation during snapshot comparison, non-persisted full assessment preview, confirmed immutable persistence, and cluster-filtered history.
- Direct tool task preparation is exposed for Nmap discovery, OS detection, NSE (including a validated custom script/category selector), Subfinder passive domain enumeration, HTTPX origin discovery, and dnsx DNS inventory, matching the current executable-adapter contract. Other tools remain catalog/import/guidance capabilities until an adapter exists.
- Planner evidence is selected from engagement-owned saved network/web/SBOM/source-code reports or Kubernetes analyses and combined with reviewed Task artifacts. Core validates ownership, source integrity and target/context binding. Handoff creates a Task only and never dispatches it.
- Global search, multi-project tab restoration, richer project lifecycle actions, and a cross-view activity center remain future workspace improvements. Dashboard, navigation, settings, diagnostics, reports, timeline, Knowledge Base and adapter inventory already exist.

## Delivery order for parity

1. **Workspace navigation and context:** dashboard, consistent navigation/back/cancel, searchable Project/Engagement selectors, project and engagement detail/actions, context switching safeguards.
2. **Assessment workspace:** Scope, assets/observations/relationships, evidence, findings/events, recommendations, timeline.
3. **Core Planner and tool workflow:** operation discovery, lifecycle entry at any phase, missing-input/evidence prompts, plan preview/history, tool selection, handoff and artifact review.
4. **Task Manager:** create/list/detail, queue and status transitions, approvals, cancellation/retry where supported, progress/reconnect, events, artifacts and recovery.
5. **Analysis and results:** scanner import/paste, report history/show/compare, reporting.
6. **Administration and diagnostics:** Worker controls, API launch/help, settings and environment diagnostics.
7. **Parity qualification:** argument-level audit, negative/boundary tests, TTY/headless behavior, Windows/Kali clean installs, and Core state parity.

## Definition of complete

- Every explicit CLI command capability is either available through a guided interactive workflow or explicitly classified as intentionally script-only/operational with a documented reason.
- Human workflows do not require copying UUIDs or writing JSON for routine actions. Advanced structured editing remains available.
- Every interactive action calls the same application service/Core path as the explicit command and GUI; no presentation layer duplicates policy or persistence logic.
- Tests verify the same resulting state and policy decisions through interactive and explicit interfaces, including invalid input, cancellation/back, missing prerequisites, scope denial, and recovery.
- The interactive interface is usable on Windows and Kali, with a robust plain-terminal fallback and no implicit API startup.

## TUI evolution rule after CLI UX completion

Once the CLI UX parity milestone is accepted, subsequent product development must advance the interactive TUI in parallel with the explicit CLI. A new Core capability is not considered delivered until both interfaces expose its appropriate operator workflow, share the same application service, and have parity/regression coverage. This is a delivery rule for post-parity feature development; it does not divert the current effort from completing the existing CLI feature inventory first.


## Native Textual Results & Administration coverage — 2026-12-09

UX-CLI-5 adds the following native Textual workflows on top of the earlier guided workspace capabilities:

| Area | Native Textual coverage |
|---|---|
| Reports & History | Engagement-scoped/global saved-report listing, source provenance and SHA-256, result details, JSON export to a new path (refuses overwrite), and two-report comparison across normalized report collections |
| Timeline | Active-Engagement event list, bounded limit (1–500), event detail/provenance view |
| Knowledge Base | Offline category browsing, local search, article reader, source records, and corpus validation |
| Settings | Persisted language, default/dark/light theme, and detailed/compact result density; existing schema-v1 settings remain compatible |
| Diagnostics | Read-only Python/platform/terminal/color, database configuration/connectivity, pg_dump, Knowledge Base, and adapter-registry checks; no secret values displayed |
| Backups | PostgreSQL custom-format backup with explicit BACKUP confirmation, credentials kept out of argv, incomplete-output cleanup, and pg_restore archive-list verification |
| Adapter inventory | Registered integration maturity, execution-adapter flag, declared actions/platforms, and local executable discovery; no unsupported enable/disable control is fabricated |
| Help/navigation | Discoverable global keyboard shortcuts for all major workspace views and a dedicated help screen |

The adapter view intentionally remains inventory/availability management until the Core registry supports dynamic adapter configuration. Backup restore is not exposed: replacing a live database is a destructive recovery operation and requires a separate guarded workflow. New results/admin views share the workspace visual system and runtime English/Russian relabeling; Textual Pilot and backup-service tests cover the delivered behavior. Full CI and manual Windows/Kali qualification remain release gates.


## UX-CLI-6 — parity and release qualification

The UX-CLI-6 work is split into automated qualification and platform release qualification. The current CLI exposes 25 top-level command families and 95 nested subcommands. Regression tests pin all root families and nested subcommands, and the asset argument-parity test compares every registered asset parser argument with the guided workspace controls. Current classifications are 18 guided families, one partial family (evidence), and two operational families (worker and serve). The manifest guard prevents silent command drift; targeted state and output tests verify that controls reach the shared Core services rather than acting as decorative UI.

| Qualification area | Current state | Remaining acceptance evidence |
|---|---|---|
| Command and argument inventory | Automated manifest covers all 25 root families and 90 nested subcommands; all asset subcommands and parser arguments are mapped to TUI controls | Extend the argument-level manifest whenever CLI options are added or changed |
| Core service reuse and state parity | Analyze, Docker, Kubernetes, assets, relationships, and assessment history call the shared application/Core/storage services; parity tests cover import metadata, temporal/audit correlation, preview without persistence, and confirmed immutable save | Add parity tests alongside future CLI capabilities; do not duplicate parser, policy, or persistence logic in the TUI |
| Textual navigation and keyboard | Global shortcuts, help view, Select interaction, Pilot coverage, and automated 80×24/100×30 layout smoke coverage | Manual keyboard-only review at narrow terminal sizes and supported terminal emulators |
| Visual system | Shared APTT crimson/graphite themes, semantic focus/selection/status states, and persisted light/dark choice | Capture manual screenshots on supported terminals and review contrast |
| Headless behavior | TTY detection, non-TTY help fallback and no implicit API startup are covered by launcher tests | Clean terminal checks on Windows and Kali |
| Windows packaging | Installer contract and Windows installer CI job are automated | Manual clean-install/update qualification on a supported Windows host |
| Kali/Linux packaging | Linux installer contract and shell-level tests exist | Manual clean-install/update qualification on Kali Linux |
| Accessibility/fallback | Semantic text labels, keyboard navigation, color-independent status text, theme-aware styling, NO_COLOR detection, and automated narrow-terminal rendering smoke coverage | Manual review of limited-color terminals, contrast, clipping, and screen-reader behavior where supported |

The interactive workspace deliberately distinguishes guided human workflows from operational controls. Worker execution and API serving are explicit operational functions, not ordinary assessment screens. Asset workflows expose every registered asset subcommand and parser argument through guided controls, and call the same Core services as the explicit CLI. The Analyze workspace writes the same JSON report artifact contract as `analyze --output`, including when local history is disabled; it refuses to overwrite an existing destination. Saved reports can also be exported from Report History without overwriting an existing file.

Automated UX-CLI-6 implementation acceptance requires the command/argument inventory, parity tests, full CI, and narrow-terminal/NO_COLOR checks to pass. Manual clean-install, update, keyboard, contrast, and clipping checks on supported Windows and Kali terminals remain platform release qualification tasks; automated CI does not claim those physical-host checks have been performed.


## Campaign start and lifecycle navigation

The Dashboard is the guided entry point for the assessment workflow. It exposes direct navigation to Projects, Campaigns (Engagements), Core Planner, and Tasks, and explains the sequence from workspace setup through Task handoff. Creating an Engagement now includes an explicit starting lifecycle phase selector covering all supported entry points, including campaign planning, reconnaissance, vulnerability assessment/research, PoC research, access, internal operations, cleanup, and reporting. The selected phase is persisted through the existing Core `create_engagement` service. Editing campaign metadata does not silently rewrite the original entry point.

The TUI Dashboard's **Start new campaign** action begins a guided flow: it creates a Project when none is selected, or lets the operator select/create a Project, then opens the existing Engagement form with the independent profile, mode, Scope, impact, and lifecycle-entry controls. Successful creation selects the new Engagement through `WorkspaceContextService`.

CLI Shell's bare `campaign` command starts the same guided flow. Explicit CLI commands provide `campaign start`, `campaign list`, and `campaign open [name]`. Start asks for a campaign name and objective, optionally reuses an active Project, and applies documented defaults unless the operator chooses advanced settings. Open resolves an exact human-readable name or offers an interactive numbered picker; ambiguous names are rejected instead of selecting the wrong campaign. Both creation and resume persist the active context. JSON mode keeps prompts and menus on stderr so stdout remains machine-readable.

The Dashboard guards Planner and Task Manager navigation when no active Engagement exists and directs the operator to campaign selection instead of opening an empty workspace. Campaign setup does not execute tools. Scope, impact, assessment profile, operating mode and Stealth Strategy are persisted as operator-selected assessment context and audit metadata; they are not product permission gates. Worker dispatch still requires a valid active Task/Engagement context and reports actual adapter, environment, task-state and cancellation failures.


## Terminal visual regression hardening

The workspace palette is now explicitly defined in APTT's graphite/crimson colors instead of inheriting semantic colors from the active Textual terminal theme. This prevents terminal theme defaults from reintroducing cyan/teal controls and inconsistent accent colors. Buttons, focus/hover states, data-table headers/cursors, notices, and semantic task states use the same red-team palette with contrast-adjusted shades.

Vertical layout no longer assigns an unbounded `1fr` height to every DataTable. Tables use bounded content heights, with a tighter cap on the Engagement list so campaign history and the campaign editor remain reachable. Engagement editor content can scroll within its available area, and workflow action buttons have a lower minimum width so they can fit in narrower terminals. Added regression checks for explicit palette values, the absence of inherited semantic theme tokens, and bounded table/editor sizing.


## Russian localization: Core Planner and selected plans

Core Planner option labels now localize operation titles, lifecycle entry points, evidence keys, and operation identifiers without changing their stable internal values. The saved-plan selector and history table show translated operation names and statuses while retaining plan IDs as internal values. Selecting a saved plan renders its operation, entry point, status, expected evidence, missing prerequisites, verified evidence, linked Task results, and artifact verification state through the Russian localization layer. Prerequisite descriptions for the built-in operation registry are localized as well.

Dynamic identifiers remain unchanged where they are data (plan IDs, hashes, CVE/CWE identifiers, hostnames, addresses, tool IDs). Stable machine-readable phase/domain/evidence identifiers are presented as readable localized labels rather than raw snake_case. Regression coverage verifies representative operation, phase, evidence-key, and status translations.


## Workspace-wide Russian labels and control styling

The localization layer now covers the remaining navigation labels and common lifecycle vocabulary used by the workspace, including campaign creation, project/assets navigation, Planner, Tasks, Reports, Knowledge Base, operating profiles, scope modes, execution impact, and queue states. Dynamic identifiers remain unchanged where they are operational data; display labels are translated before rendering.

Multiline text input, checkboxes, radio buttons, switches, and scrollbar tracks now have explicit graphite/crimson styling and visible focus treatment. These styles are shared across workspace screens rather than depending on terminal defaults.


## Twelve-stage assessment navigator — 2026-12-10

The Textual workspace now exposes an **Assessment Stages** view from the sidebar, Dashboard, and the `G` keyboard shortcut. It lists all twelve lifecycle areas independently; the operator can select any stage without completing earlier stages. The detail panel shows the stage purpose, current implementation maturity, and any Core operations currently registered for that stage.

| Stage | Navigator destination | Available Core operations / current boundary |
|---|---|---|
| Engagement Setup | Engagements | Project/Engagement creation and campaign settings are partially implemented. |
| External Reconnaissance | Analyze | `network.service_inventory`, `web.endpoint_inventory`, `source.sbom_import`; import/analysis coverage is broader than executable discovery. |
| Vulnerability Research | Findings | `source.dependency_review`, `source.code_review`; CVE and selected advisory research exist, while complete CWE-first coverage remains open. |
| PoC Engineering | PoC Workbench | Typed diagnostic/exploit/written identities, SHA-256 revision history, static validation, acknowledged execution attempts, append-only result history and attempt-bound Evidence are available through Core/API/CLI/TUI. Generated/imported source is editable across CLI Shell, regular CLI, TUI and API. Finding-guided diagnostics and bounded read-only CWE-639/CWE-863 exploit proofs are available; unsupported exploit classes receive an editable scaffold. Finding-linked PoCs can run locally or enter the acknowledged Worker queue through `poc_operator`, with exact revision digest verification, streamed output, bounded capture, cancellation and Evidence lineage. Standalone PoCs remain local and taskless. Runtime isolation/sandboxing and broader vulnerability-specific proof coverage remain open. |
| Initial Access | Tasks | Generic Task Manager only; exploit execution adapters and confirmed Access Context lifecycle are not implemented. |
| Internal Reconnaissance | Container & Kubernetes | Kubernetes inventory/audit imports and selected RBAC/workload analyses are registered; general session-bound discovery remains open. |
| Privilege Escalation Research | Container & Kubernetes | `kubernetes.rbac_path_review`; general host privilege-escalation workflows remain open. |
| Persistence Research | Assets & Evidence | Evidence browsing only; no dedicated persistence workflow. |
| Post-Exploitation Research | Assets & Evidence | Evidence browsing only; no session-bound post-exploitation workflow. |
| Lateral Movement & Pivot Research | Assets & Evidence | Asset relationship browsing only; no validated transition workflow. |
| Cleanup & Recovery | Tasks | Task history only; cleanup obligations and restoration verification are not implemented. |
| Reporting | Reports & History | Engagement-linked reports/history exist; lifecycle-wide coverage reporting remains incomplete. |

For a stage with registered operations, the operator may select one and open it in Core Planner. The Planner still evaluates prerequisites, profile compatibility, impact, and evidence; it does not execute tools. An active Engagement is required before a plan can be opened. Task handoff and Worker dispatch remain separate actions.

For a stage without a registered operation, the navigator disables the Planner action and explains the missing capability. Its related workspace is provided only for inspecting currently available records or guidance; it must not be interpreted as an implemented stage workflow. The navigator is therefore a discoverability and entry-point surface, not a lifecycle completion claim.

Regression coverage verifies the twelve rows, operation availability for reconnaissance, the explicit PoC Engine gap, routing to the Analyze workspace, and the active-Engagement guard before planning.


## PoC Engine vertical slice (2026-12-25)

| Capability | CLI | TUI | Core/API | Current boundary |
|---|---|---|---|---|
| Create and list PoC definitions | Yes | Yes | Yes | User-authored/imported metadata; no remote discovery |
| Immutable source revisions | Yes | Yes | Yes | Append-only revision snapshots with SHA-256 |
| Static validation history | Yes | Yes | Yes | Metadata, supported syntax parsing and heuristic source indicators; no execution |
| Acknowledged execution attempts | Yes | Yes | Yes | Explicit risk acknowledgement, immutable revision/validation binding and idempotent attempt creation; operator performs execution outside APTT |
| Result and Evidence history | Yes | Yes | Yes | Append-only outcomes/events; Evidence must use `poc_execution` and identify the exact attempt; finding-linked PoCs create a deferred `poc_operator` Task; Task and Evidence lineage are validated and finalized together |
| Runtime validation and automated dispatch | No | No | No | Sandboxed runtime adapter and Task/Worker policy integration remain future work |


## Attack Graph TUI workspace and filters

The Textual workspace now exposes the engagement-scoped Attack Graph projection with separate node, edge, and path tables. Operators can search across graph labels and filter edges by evidence state and paths by evaluator state without changing the underlying projection. Selecting an edge or path opens its provenance, evidence IDs, impact state, and evaluator blockers. The workspace remains read-only: it does not create evidence or infer a confirmed path from inventory.


## Guided PoC Workbench in CLI Shell

Inside a PoC-related stage, bare `poc` or `poc list` shows PoCs in the active Engagement plus standalone PoCs; with no active Engagement it shows only standalone PoCs. `poc start` creates an acknowledged attempt without executing source. `poc run` executes the selected revision locally, while `poc queue` requires a Finding-linked PoC in an active Engagement and sends the exact revision to the background Worker after explicit risk acknowledgement and reason. Both paths use generated idempotency keys and retain the selected revision digest. The Worker streams bounded stdout/stderr, records full-stream hashes/byte counts, and binds result Evidence to the exact Attempt and Task. Standalone PoCs can be inspected, edited, started and run locally without fabricated campaign records; they cannot be queued to the Engagement Worker. Cancellation and lease-loss outcomes are reconciled through the PoC Attempt lifecycle; generic Task transitions cannot bypass that reconciliation. Direct `aptt poc ...` commands remain available for scripting and non-interactive workflows.

## Stage context, planning, and execution semantics

The interactive CLI Shell accepts both `stage open <stage_id>` and `stages open <stage_id>`. A successful open prepares or restores the stage's standalone Engagement context and changes the prompt, for example:

```text
aptt[external_reconnaissance] >
```

Inside a stage:

| Command | Meaning |
|---|---|
| `operations` | Browse the operations registered for the current stage, including purpose, required inputs, action type, and expected Evidence. |
| `plan` | Select an operation, collect its inputs, evaluate prerequisites and policy compatibility, then save an immutable plan. It does **not** create a Task or start a Worker. |
| `run` | Perform the planning flow, then hand the exact newly saved plan to Task Manager. The explicit `run` command queues the Task without an additional confirmation; `task`/handoff can be used when the operator wants to inspect a created Task before starting it. |
| `task` | Inspect and manage Tasks, including reviewing completed artifacts before accepting them as Evidence. |
| `activity` | Show stage plans, Tasks, normalized latest Worker results, Findings, Evidence records, and the latest Worker-triggered Planner refresh. |
| `guide` | Show the stage-specific existing command families and distinguish Worker execution from evidence-driven review/import workflows. |
| `results` | Show normalized hosts, services, endpoints and scanner observations from a selected Task; no download is required. |
| `findings` | Separate canonical Engagement Findings from unreviewed scanner observations for the active stage. |
| `status` | Show every registered operation's latest plan/Task state, Worker heartbeat, artifact integrity availability and finding counts. |
| `watch` | Poll operation/Task state and newly persisted results until Ctrl+C. |
| `back` | Leave the current stage, clear its persisted active-stage selection in both local workspace context and the Engagement, and return to the global Shell while preserving the selected Project/Engagement. The cleared stage does not reopen on the next Shell/TUI launch. |

A typical external-reconnaissance flow is:

```text
stages open external_reconnaissance
operations
plan
run
activity
```

For a Worker-backed operation, `run` creates a Task from the plan produced in that same command; it does not ask the operator to identify a plan by UUID or accidentally select an older matching plan. A running Worker process must be available to claim queued Tasks. In native/source deployments, start it in another terminal with `aptt worker --worker-id worker-host-a --concurrency 1`; the standard Compose installation starts the Worker service. Pressing Enter at the third-party prompt means `unknown`; the prompt is still part of the guided handoff, not a new Shell command. A completed Task is inspected with `results`, `findings`, or `task results`; raw artifacts are optional exports, not the normal results view.

An unscoped Engagement has no target allowlist and is not authorization. Plan status, Scope, impact, operating mode, and Stealth Strategy are planning/provenance metadata, not product permission gates. Operator-selected Tasks can be handed off regardless of advisory plan status; Worker execution still reports actual adapter, environment, task-state, and cancellation failures. The Shell formats command output with a neutral body, distinct section headings, green success states, yellow prerequisite/Scope warnings, and red errors instead of coloring all output green. JSON plan snapshots are summarized rather than dumped as large internal documents. The `guide` command provides a concise command-family map for each of the twelve stages, including the Engagement/Scope workflow for `engagement_setup`.


## Stage operation execution coverage — 2026-12-17

The stage navigator exposes all twelve lifecycle stages, but registered Core operations do not all represent executable scanners. The current registry contains 23 operations across 11 stages; `engagement_setup` is a workspace/setup stage and has no Core operation entry.

| Stage | Registered Core operations | Worker-backed operations | Current workflow boundary |
|---|---:|---:|---|
| `engagement_setup` | 0 | 0 | Engagement, Scope, and campaign setup use the shared workspace commands; no stage-specific Core operation. |
| `external_reconnaissance` | 5 | 4 | Nmap, Subfinder, HTTPX and dnsx collection; SBOM/source inventory is operator-supplied and has no Worker adapter. |
| `vulnerability_research` | 4 | 1 | Nuclei scan is Worker-backed; source/dependency review and finding validation are evidence-driven Core workflows. |
| `poc_engineering` | 1 | 0 | PoC authoring/revision/static validation use the PoC Engine workbench; the stage operation is a review/planning entry point, not a Worker scan. |
| `initial_access` | 1 | 0 | Readiness and authorization review only; no automatic initial-access execution. |
| `internal_reconnaissance` | 6 | 0 | Kubernetes inventory/audit/snapshot imports and RBAC/environment review consume operator-supplied evidence; no Kubernetes Worker adapter is registered. |
| `privilege_escalation_research` | 1 | 0 | Evidence-driven privilege-path research; no escalation execution. |
| `persistence_research` | 1 | 0 | Persistence exposure/detection review; no persistence installation or modification. |
| `post_exploitation_research` | 1 | 0 | Post-access evidence correlation; no destructive or data-exfiltration operation. |
| `lateral_movement_pivot_research` | 1 | 0 | Trust/reachability path research; no pivot or adjacent-system authentication. |
| `cleanup_recovery` | 1 | 0 | Activity reconciliation and operator-reviewed recovery checklist; no automatic cleanup. |
| `reporting` | 1 | 0 | Evidence synthesis and reporting workflow. |

The five Worker-backed operation mappings are explicit: `network.service_inventory → nmap`, `network.subdomain_enumeration → subfinder`, `network.dns_resolution → dnsx`, `web.endpoint_inventory → httpx`, and `web.vulnerability_scan → nuclei`. The Shell now labels this distinction in each operation catalog and refuses to imply that an evidence-driven review plan can be queued to a Worker. For non-Worker operations, `plan` remains useful for prerequisite analysis and planning, but `run` reports that no executable adapter exists and does not create a misleading queued Task.


## CLI Shell settings, results and stage-wide activity — 2026-12-18

The Shell exposes two separate guided commands. `config` edits local workspace preferences (language, theme and output density); `settings` edits assessment configuration (profile, operating mode, impact, Scope and Stealth Strategy) for the active Engagement or selected standalone stage context. Operators do not need to start a campaign or manually create Project/Engagement records merely to configure an assessment.

The guided settings workflow persists the same Engagement and Scope/Stealth records consumed by the TUI and regular CLI:

- Assessment profile: black-box, gray-box, white-box or hybrid.
- Operating mode: manual, assisted or automated.
- Execution impact ceiling: passive, low-impact, active or intrusive.
- Scope mode: explicit scoped targets or unscoped mode with a recorded reason.
- Scope inclusions and exclusions, optional port/protocol restrictions, permitted action categories, and an explicit timezone-aware expiry.
- Stealth profile, execution approach, request rate, concurrency, collection depth, retry budget, scheduling windows, defender-awareness state, expected telemetry, detection objectives, stop conditions, recovery plan and operator pause preference.

The wizard is a configuration interface, not an authorization shortcut. Unscoped mode still has no target allowlist and is not authorization. Task dispatch and Worker execution preserve the selected Scope, impact, operating mode and Stealth Strategy as provenance. The Worker records fresh advisory Scope decisions and does not block an operator-selected action merely because a target is marked out of scope; it still validates task/engagement lineage and reports genuine adapter or environment failures.

### Task results are the normal workflow; raw export is optional

`task results <number>`, stage `results`, `activity`, and `status` render normalized results directly in the terminal. The result view loads integrity-checked normalized Task artifacts where the Task result contains only a summary, including Subfinder subdomains, dnsx record observations and HTTPX endpoints. Nmap and Nuclei host/service/finding output remains directly visible as well. These observations retain their unverified status until the applicable review/evidence workflow confirms them.

`task artifacts <number>` is metadata-only and never starts a preview/download prompt. A raw file is exported only through the explicit `task export <task-number> <artifact-number> [path]` command. The artifact remains stored in APTT when no export is requested.

### Status and the setup stage

`status` lists registered operation state, plan/Task counts, latest Task state, Worker/heartbeat information, artifact integrity metadata, findings and a normalized result preview for completed Tasks. `watch [seconds]` polls persisted state until Ctrl+C; it does not start, retry or execute Tasks.

The `engagement_setup` stage intentionally has no Core operation registry entries. Its `task`, `results`, `findings`, `activity` and `status` views therefore operate on the active Engagement's shared records rather than filtering everything out through an empty operation list. The other eleven stages retain their operation-scoped Task/finding views. Stage help includes the common settings command and the command families documented by each stage's guide.

The interactive Shell now keeps raw artifact export separate from normalized result inspection and uses the same standalone context/configuration records as the other clients. This closes a CLI usability gap; it does not imply that all 23 Core operations have Worker adapters or that evidence-driven stages perform active access/persistence/lateral-movement actions.


## Operator usability audit — 2026-12-19

This audit supersedes the stale 2026-12-18 gap list above. The implementation and regression tests on `main` now cover the following Stage Hub and CLI Shell workflows:

- **Operation execution details:** CLI Shell and the Textual Stage Hub use the same `operation_execution_preview` builder. Worker-backed operations show tool, adapter, effective profile, exact adapter-generated argv, saved options and a direct configuration path. Required inputs/evidence, supported assessment profiles, action category and expected Evidence are shown alongside the preview. Stealth Strategy is displayed separately and is never represented as a native scanner flag.
- **Operation-level configuration:** `operations configure [operation_id]` in Shell opens the selected operation's actual adapter profile. In TUI, **Tools** from Stage Hub selects the corresponding operation tool and opens the shared schema editor. The editor supports built-in Nmap profiles, validated options, named presets, manual configuration and an exact target-specific argv preview.
- **Shared tool settings:** Tool profile schema v2 preserves existing schema-v1 active settings and adds named per-tool presets. CLI and TUI can list/save/activate/delete presets. Nmap settings reach the Worker and adapter: TCP/UDP profiles, explicit ports, SYN, ARP discovery, OS/service/version detection, NSE, T0–T5, retries, host timeout, probe delay, packet-rate cap, source port and additional argv tokens. Additional tokens are JSON string-array values passed directly to subprocess argv, never through a shell; positional target and APTT-managed output arguments cannot be replaced. The same adapter constructs the preview and runtime command.
- **Task lifecycle:** `task open` selects a Task through an arrow-key picker and shows its details, attempts, results, immutable events and artifacts. The stage-aware handoff guide distinguishes a created Task from a queued Task, explains native/Compose Worker startup, monitoring, results, artifacts, cancellation and retry. Explicit `run` queues the Task without a second confirmation.
- **Worker failures:** timeout/cancel paths preserve bounded partial stdout/stderr artifacts. Task detail views in Shell and TUI pass retained stderr to the shared diagnostic helper. The regression case for target `192.168.1.103` verifies that a timed-out Nmap Task retains both partial artifacts. Shell/TUI tests additionally verify that an Nmap `Host seems down` stderr artifact produces a reachability/discovery diagnostic. No global timeout increase is used as a workaround.
- **Context navigation:** Shell retains the full argparse command model, flags, help, completion, history and non-interactive dispatch. The `stage open <stage_id>` / `stages open <stage_id>` commands provide direct stage entry; all twelve stage IDs remain available. `back` clears the persisted active-stage selection while preserving Project/Engagement selection, so a later Shell/TUI launch returns to the global workspace instead of reopening the departed stage. TUI keeps the equivalent Stage Hub and shared Core Planner navigation.
- **Dynamic identifier completion:** Shell resolves supported Project, Engagement, Task, Operation, Plan, Finding, Recommendation, Asset, Relationship, Attack Path Claim, Evidence, Artifact, PoC, report, Kubernetes-analysis, CVE and CWE IDs in actual accepted argument positions. It uses the active or explicit Engagement, narrows Task/Operation suggestions to the active Stage where applicable, supports `--flag value` and `--flag=value`, inserts full IDs and displays short IDs with contextual labels. It does not invent completion for unsupported argument positions.
- **Campaign Discovery / Next Actions:** `discovery show` (or `discovery show --json`) builds a read-only Engagement snapshot with asset classification, confirmed/hypothesis relationships, per-asset operation candidates and coverage gaps. TUI Campaign discovery presents the same snapshot, lets the operator inspect candidate rationale and Evidence references, and opens the selected operation in Core Planner. No Task is created or executed by refreshing/selecting a recommendation.
- **CVE/CWE PoC context:** `poc context` resolves explicit or Finding-linked CVE and CWE context independently; `poc context --help` documents accepted selectors. Finding-linked PoC revisions retain the context and source report/hypothesis provenance. TUI PoC workspace previews the same read-only context; the context preview itself does not retrieve or execute source, while separate explicit Workbench actions support local or Worker-queued execution.
- **Read-only manual assessment:** `aptt manual [stage_id]` / `manual` prepares a command from the shared Core plan and adapter preview, displays target, Scope mode, assessment profile and Stealth Strategy, and never starts a process. `manual submit` imports operator-supplied stdout and optional stderr through the shared assessment importer. Stdout-only, stdout+stderr and stderr-only diagnostic reports are persisted; imported observations create Evidence records when the parser recognizes assets/findings. TUI uses the same importer and now accepts stderr-only manual diagnostics too.

### Outstanding operator qualification (release gates; not a blocker for M7 engineering)

1. CI must pass on the current source base; check the linked workflow run rather than relying on a historical green run. Current qualification is [run 52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579): 2,032 tests passed, Ruff, PostgreSQL schema/migrations, Windows Installer, Fuzz Smoke and container build passed. GUI build/publish jobs remain intentionally skipped.
2. Perform manual terminal qualification on supported Windows and Kali installations: keyboard-only navigation, narrow-terminal layout, command completion/history, color/NO_COLOR, task selection and manual import. CI and source-level tests do not substitute for physical-terminal checks.
3. Exercise at least one real Worker-backed scan and one manual-import flow in a clean local PostgreSQL deployment, then inspect persisted Task attempts, partial artifacts, normalized observations, Evidence and Planner follow-ups. The 192.168.1.103 regression is an automated deterministic reproduction, not a claim that the user's live host was scanned in this audit.

The GUI is deliberately excluded from this workstream. No new GUI screens, controls or GUI-only business logic are part of M7; GUI development resumes only after the standalone APTT product is complete.

The 12 lifecycle stages are all independently discoverable, but lifecycle maturity remains separate from operator UX: the current Core registry has 23 operations across 11 stages and five scanner Worker integrations (Nmap, Subfinder, HTTPX, dnsx and Nuclei), plus the separate `poc_operator` Task adapter for Finding-linked PoC execution. Other registered operations are evidence-driven Core workflows and must not be presented as executable scanners. See [current-state-audit.md](current-state-audit.md) for the complete lifecycle maturity and Milestone 7 boundary.


### Tool-profile parity note

The shared profile store/editor now exposes schema-backed native options for
all five Worker adapters. Nmap retains its detailed scan profiles and argv
validation. Subfinder exposes passive source selection, recursion, concurrency
and time budgets; HTTPX exposes request method, output fields and request
budgets while keeping redirects disabled; dnsx exposes record types and query
budgets; Nuclei exposes severity, tags/templates and scan budgets. Each adapter
resolves the same per-user saved profile while building argv, so operation
preview and Worker command construction use the same implementation. Adapter
regression tests cover effective argv for the four non-Nmap integrations. CI
must pass before these additions are considered qualified.


### Durable Core handoff lifecycle

`aptt operations handoffs --engagement-id <id>` lists persisted Core plan-to-Task handoffs with live Task status, current attempt, error summary, artifact count, and a reproducible handoff command. The API exposes the same engagement-scoped view at `GET /v1/engagements/{engagement_id}/operation-handoffs`. The TUI uses the same Core handoff service and surfaces the durable handoff reference after creation. Repeating a handoff for one immutable plan returns its existing Task rather than creating a second Task. Worker-feedback candidates carry their source Task attempt and candidate key through plan persistence and handoff; the handoff boundary revalidates that the source Task attempt and latest successful candidate snapshot are still current. Handoff remains operator-selected and never dispatches a Task.


The TUI PoC workspace exposes operator-local execution and explicitly acknowledged Worker queueing. It displays the linked Task alongside each attempt, verifies the exact revision digest in the Worker, and records results against the same Attempt/Task/Evidence lineage. Cancellation and lease loss terminate the process and reconcile the Attempt and Task; generic Task transitions cannot bypass this reconciliation. Worker stdout/stderr are streamed to Task events with bounded live preview and bounded retained capture, while full-stream SHA-256 and byte counts remain in the process result. Every PoC start/result event is also included in the Engagement Activity timeline with exact attempt, revision, validation, source hash and Task lineage.


## 2026-12-26 — Diagnostic generation client coverage

- Added `poc edit` to CLI Shell's guided PoC selector and `poc edit <poc_id>` to open the current source in the configured CLI editor; both save operator changes as a new revision.
- Added `poc generate-exploit-from-finding` for read-only CWE-639/CWE-863 proofs and editable exploit scaffolds, with matching API and TUI workflows. Generated diagnostic/exploit revisions are statically validated and the validation record is returned with the revision.
- Added `poc generate-diagnostic` to the regular CLI command tree, with bounded HTTP status, response-header and body-marker templates, timeout controls, Finding/CVE/CWE context options, immutable source persistence and explicit no-execution output.
- CLI Shell inherits the same command through the shared parser and now documents it in PoC Engineering stage help.
- TUI PoC Workbench now exposes the same deterministic templates and generates source/contract content directly into the editor; the operator reviews it and explicitly creates the immutable PoC record.
- Existing user-authored/imported source workflows remain unchanged. No TUI execution or network call was added.


### Operator edits are validated as new revisions

- Saving a manual source edit in CLI, CLI Shell, TUI or API appends a revision and automatically runs non-executing static validation against that exact revision.
- The validation result and source digest are returned or shown alongside the new revision. A failed check does not discard operator work; the source remains editable for another revision.
- Execution attempts continue to bind to the exact revision, SHA-256 and validation record. A previous revision's passing validation is never reused for newly edited source.
