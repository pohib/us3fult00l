# APTT CLI interaction and usability specification

Status: normative operator-experience specification. The current implementation boundary and interactive parity gaps are tracked in [CLI UX coverage](cli-ux-coverage.md) and [the current-state audit](current-state-audit.md). Stage Hub and CLI Shell expose the currently registered Core workflows, but this does not imply that every lifecycle capability is implemented. GUI is a deferred future client and is not part of the current implementation workstream.
Canonical language: English. Repository documentation and commands remain English; TUI localization is maintained separately. The CLI must work on Windows and Kali Linux, including headless terminals.

## Product principle

APTT CLI is a first-class operator interface to the same deterministic Core used by the GUI. It is not a bag of administrative subcommands, a JSON-only maintenance interface, or a terminal imitation of GUI screens. A user must be able to operate every implemented Core workflow from the terminal without memorizing internal identifiers, repeatedly copying IDs, hand-authoring JSON, or consulting a guide for routine actions.

The CLI and GUI may use different interaction patterns, but they must expose the same capabilities, state transitions, policy decisions, evidence, and results. Business logic belongs in Core services, never in either presentation layer.

## Two complementary interaction surfaces

1. **Interactive operator workspace** — the default human-friendly experience. It provides guided navigation, contextual actions, selection lists, forms, previews, progress, and readable result views.
2. **Command and automation interface** — explicit commands and stable flags for shell composition, scripts, CI, remote automation, and repeatable workflows. It provides machine-readable output, deterministic exit codes, quiet/verbose modes, and non-interactive behavior.

Neither surface is allowed to be a second-class implementation. Interactive actions call the same application/Core services as explicit commands; explicit commands call the same services as the interactive workspace.

## Launch and navigation

- A bare `aptt` launch in an interactive terminal asks the operator to choose the Textual Operator Workspace (TUI) or the persistent CLI Shell; it must never start the HTTP API implicitly.
- `aptt tui` and `aptt shell` enter those interfaces directly. The CLI Shell delegates to the same argparse parser and command dispatcher as one-shot CLI commands; it must not maintain a second command implementation.
- The CLI Shell provides nested command completion, persistent history, and a host-mediated `update` command that invokes `scripts/update.sh` and returns to the shell after the update.
- Prompt styling is semantic: the literal `aptt` identity is bold red, the active workspace context is a distinct warm neutral, and all operator-entered text is bold white. Command output is styled independently; successful result output uses green, while errors use red. Partial input is never marked invalid while the operator is still typing.
- The concise stage grammar accepts both `stage <stage_id>` and `stage open <stage_id>`; `stage open` without an identifier lists the stages. Opening a stage changes the persistent Shell prompt context to `aptt[stage_id] >` until `back` returns to the global workspace. Within a stage, `operations`, `plan`, `run`, `task`, `activity`, and `history` are context-aware shortcuts. `run` guides operation input collection, persists a plan, creates the Task and queues it as the operator's explicit command. It does not add a second confirmation. `task`/handoff can be used when the operator wants to inspect a created Task before starting it. `stage <stage_id> operations` discovers operations for that stage, `stage <stage_id> plan` guides planning, and `stage <stage_id> run` guides the full plan-to-Task handoff without hand-written JSON or UUID entry.
- The full animated banner appears only for `aptt info` and CLI Shell startup. TUI startup uses a distinct Operator Workspace banner; help/version output stays free of animation.
- `aptt --help`, `aptt <command> --help`, and every explicit command remain non-interactive and safe for scripting.
- In a non-TTY environment, bare `aptt` prints concise help and exits successfully; it must not block waiting for input.
- The workspace has persistent navigation for Dashboard, Projects, Engagements, Scope, Assets, Evidence, Findings, Core Planner, Tasks, Tools, Reports, Timeline, and Settings/Diagnostics as those capabilities become available.
- Every screen has clear breadcrumbs, a visible current project/engagement context, a Back action, and a consistent exit path. Keyboard navigation and shortcuts are discoverable.
- The terminal UI resizes cleanly, handles narrow terminals, supports common Windows/Kali terminal emulators, and provides a readable plain-text fallback when advanced terminal capabilities are unavailable.

## Context-first campaign workflow

- Users select or create a Project and Engagement through searchable, human-readable lists. UUIDs are secondary diagnostic details, not routine navigation requirements.
- The active workspace context is visible and can be changed explicitly. Context persistence is documented, user-controlled, and isolated per local user/workspace; no hidden global context may silently redirect actions.
- Engagement context automatically supplies the stored Scope mode/policy, Operating Mode, Assessment Profile, Execution-Impact Profile, Stealth Strategy, and current strategy version.
- Context changes are confirmed when they would redirect a pending action to another Engagement. Commands may still accept explicit IDs for scripting and unambiguous overrides.
- Creating an Engagement is a guided setup flow with sensible defaults. Operating Mode, Scope Mode, Assessment Profile, Execution-Impact Profile, Stealth Strategy, and lifecycle entry point remain independent settings.
- Scope preview explains the recorded target/action/time decision. Scoped and unscoped modes are clearly labelled; Scope is assessment context and audit metadata, not a product permission gate or a claim of legal authorization.

## Independent stage entry without campaign administration

The Stage Hub is a direct working entry point, not a campaign setup wizard. A user must be able to open any of the twelve lifecycle stages and use its supported operations without first creating a Project, Engagement, Campaign, Plan, or Task by hand.

- Opening a stage prepares or reuses the minimal internal assessment context through shared Core/application services. The UI must not expose internal record creation as a prerequisite for routine work.
- Ask only for operation-specific required inputs. Do not ask the user to configure every possible setting before allowing a stage to open.
- Apply saved operator preferences and safe defaults for profiles, tools, timeouts, rate/concurrency limits, and output handling. Advanced settings are optional and discoverable from the operation preview.
- Never inherit another assessment's Scope, authorization context, credentials, approvals, or policy implicitly. Do not require a Scope policy or authorization record solely to prepare or run an operator-selected action. Ask only for genuinely missing technical inputs, target details or evidence required by the selected operation.
- A stage may be entered even when earlier stages have not been run. Show missing evidence or prerequisites for the selected operation, not a global lifecycle blocker. Allow importing or supplying the missing input directly.
- A standalone assessment and a campaign use the same Core services, persistence, task lifecycle, evidence records, and provenance. Do not implement standalone work as a separate backend or duplicate existing Planner, Scope, Task Manager, or Evidence abstractions.
- Campaign creation is optional. It can link existing standalone work and its evidence without copying artifacts or losing provenance. Operators can choose a standard or custom route, skip/repeat/revisit stages, and resume work.
- The Global Tools Catalog is available from every stage and outside campaigns. Stage classification must not hide a tool from the catalog.
- Context preparation is not task execution. All normal Scope, impact, operating-mode, approval, credential, and stop-condition checks remain in force before dispatch.
- The CLI Shell and TUI must provide equivalent access to standalone stages, campaigns, and global tools. The bare-launch selector is a choice of interface, not a choice between different product capabilities.

Acceptance: from an empty workspace, a user can open each stage, prepare any currently supported operation using only its minimum required input, and inspect its preview without manually creating campaign infrastructure. Tests must also prove that standalone evidence can later be linked to a campaign and remains traceable to its original source.

## Campaign management workspace

- Scope is an engagement-owned, versioned policy, not a free-form target note. The workspace must create immutable policy versions with inclusion/exclusion rules, optional port/protocol constraints, permitted action categories, timezone-aware validity bounds, actor, and change reason. It must show policy history and persisted decisions.
- Scope evaluation must call the shared Core/storage policy path and show the exact target, action, matched rule, policy version, and allow/deny reason. A missing policy is displayed as missing policy context; it does not block an operator-selected action. Unscoped mode is clearly labelled as the absence of an allowlist, never as proof of authorization.
- Assets are listed only in the active Engagement context. Operators can add normalized asset observations and inspect source, source reference, confidence, timestamps, and creator. Shared asset identity must not merge engagement-specific observations or authorization.
- Evidence workflows must import supported scanner formats through a shared application service, enforce bounded input size, persist normalized reports, and show parser, source name, source SHA-256, findings/services/components, and warnings. Imports are bound to the active Engagement. The UI must state whether original source bytes are retained; a source hash alone must not be presented as a recoverable artifact.
- Findings provide engagement-scoped detail, lifecycle state changes, optional audit notes, and append-only event history. Status updates must call the shared storage API and be unavailable for closed engagements.
- Recommendations provide engagement-scoped rationale, target, missing data, expected evidence, tool/integration limitations, priority, and persisted lifecycle state. A recommendation is not an executed task; state changes must remain distinct from Task Manager handoff.
- Engagement configuration exposes independent Assessment Profile, Operating Mode, Scope Mode, Execution-Impact Profile, and versioned Stealth Strategy; the selected lifecycle entry point is visible and remains distinct from operation-specific inputs. Strategy editing includes rate/concurrency/depth/retry controls, scheduling windows, defender awareness, expected telemetry, detection objectives, stop conditions, recovery plan, and phase pauses. Every strategy revision requires a reason and optimistic version validation; prior versions remain inspectable.
- Campaign screens must refuse writes without an active Engagement and must never silently substitute another project or campaign. Selection and every displayed record remain explicitly bound to the active Engagement.

## Planner, tools, and tasks

- Users can enter at any supported lifecycle stage; the CLI must not force a Recon-first wizard.
- Operators can browse all integrated tools and capabilities from any lifecycle stage, filtered by domain, action, platform, availability, and integration maturity. A tool's nominal lifecycle category must not silently hide it.
- Tool detail views explain actual integration capabilities, required inputs, supported modes, expected evidence, limitations, and whether the tool is import-only, command guidance, or execution-capable.
- Core Planner views show the selected operation, entry point, available evidence, missing prerequisites, assumptions, proposed next tasks, and why each action is suggested.
- Saving a plan is visibly distinct from handing it to Task Manager. The user can inspect a plan before task creation.
- Task lists use human-readable labels and show status, progress, target, tool, operating mode, impact, Scope decision, approval state, and originating plan. UUIDs remain available in details/diagnostics and copy actions.
- Task actions are contextual: inspect, approve when required, start, cancel, retry when eligible, inspect events, and open/download artifacts. Unsupported actions are hidden or disabled with an explanation.
- Long-running work shows real progress when available and remains reconnectable after navigation, terminal resize, or process restart. The UI distinguishes queued, awaiting approval, running, cancellation requested, completed, failed, and stale/recovery states.
- Before dispatch, show a concise preview with Engagement, target, tool/profile, action, advisory Scope decision, impact, Stealth Strategy context and any approval requirement explicitly configured by the operator. Do not invent permission gates or extra confirmations for ordinary tasks; an explicit `run` command is the operator's dispatch intent.

## Input and output quality

- Routine workflows use guided prompts, searchable pickers, and validated forms instead of requiring users to write JSON.
- Advanced users can edit structured values when appropriate; validation errors are shown at the field that caused them.
- Every prompt has a clear cancel/back path. In CLI Shell, Ctrl+C clears the active input line or cancels the current guided action and returns to the prompt; Ctrl+D exits. Invalid input preserves already entered values.
- Errors explain what failed, why it failed, and the next useful action. Raw tracebacks are available only in explicit diagnostic mode.
- Results use readable tables, summaries, severity/status indicators, and expandable details. Large results support filtering, sorting, and pagination.
- Provide copy-to-clipboard where supported and safe; otherwise display selectable text.
- Progress indicators represent real task state, not fabricated percentages.
- Respect NO_COLOR and terminal color capability; semantic colors always have text labels. Secrets are masked by default and never appear in debug output, command history, or audit summaries.

## Configuration and session context

- Provide guided settings for tool paths/availability, workspace preferences, output style, default project/engagement context, and terminal behavior.
- Configuration precedence is explicit: command-line override, selected workspace/session context, user configuration, then documented defaults. Secret storage is separate from ordinary preferences.
- Provide scriptable equivalents such as `aptt context show`, `aptt context use`, and `aptt context clear` when the context service is implemented.
- Context changes are auditable where they affect persistent Engagement operations; purely local display preferences need not create Engagement events.

## Visual design and styling requirements

The Textual workspace must have a deliberate, cohesive visual design. Styling is a product requirement and is implemented incrementally throughout UX-CLI-1 through UX-CLI-6; it is not postponed to a final cosmetic pass. The conventional argparse CLI remains English and is not subject to the TUI theme/localization requirements.

### Shared visual system

The current APTT Textual theme uses a graphite foundation and restrained Red Team crimson. The dark theme uses graphite surfaces (background #0B0D12, panel #111116, surface #15151B), primary crimson #651B2A, and focus/accent crimson #A83A50. The light theme preserves the same crimson identity with light neutral surfaces and dark readable foregrounds. Semantic success, warning, and error colors remain distinct from the primary brand color. Theme colors are defined as Textual theme tokens so every component follows the persisted dark/light selection; individual screens must not hard-code a competing palette.


- Establish reusable design tokens for the supported color themes: semantic colors, surface/background hierarchy, borders, muted text, emphasis, spacing, and component states. Avoid unrelated per-screen color choices.
- Define consistent typography and hierarchy for application title, screen title, section heading, primary content, secondary metadata, helper text, and diagnostics.
- Standardize navigation, breadcrumbs, context indicators, status/severity labels, tables, forms, buttons/actions, notices, empty states, loading/progress states, and confirmation dialogs as reusable Textual components/styles.
- Give keyboard focus, selection, disabled, hover (where supported), validation error, warning, success, and destructive states clear and consistent visual treatment. Never communicate state by color alone; retain readable text labels.
- Use borders, spacing, alignment, and restrained emphasis to establish hierarchy. Avoid default-looking unstyled widgets, inconsistent padding, excessive box-drawing decoration, and layouts that waste terminal space.
- Keep the interface readable in narrow terminals and at different heights. Tables and detail panels must adapt, wrap, scroll, or provide alternate layouts instead of clipping important values.
- Support the user's persisted light/dark or named theme preference only where the terminal can render it reliably; always retain a usable automatic/plain fallback and honor NO_COLOR.
- Keep English and Russian strings within the same layout constraints. Longer translations must wrap or resize without overlapping controls or hiding actions.

### Styling work by UX-CLI milestone

1. **UX-CLI-1 — Navigation and workspace:** establish the initial design tokens and reusable Textual styles; apply them to the application shell, sidebar/navigation, Dashboard, Project and Engagement screens, context indicators, tables, forms, notices, and Settings. UX-CLI-1's functional completion does not imply that this visual foundation is fully polished; remaining foundational styling is carried forward.
2. **UX-CLI-2 — Campaign management:** apply and refine shared styles across Scope, Assets, Evidence, Findings, Recommendations, and Engagement configuration. Standardize dense data tables, filters, detail panels, evidence/provenance summaries, severity/confidence/status indicators, and validation states.
3. **UX-CLI-3 — Core Planner and tools:** style operation catalogs, capability details, prerequisite/evidence-gap views, plan previews, recommendations, dependency/sequence representations, and lifecycle context. Make assumptions, missing data, policy decisions, and confidence visually distinguishable without implying unsupported certainty.
4. **UX-CLI-4 — Task Manager:** style task queues, execution previews, approvals, live progress, event/log views, artifacts, cancellation/retry states, and reconnect/recovery notices. Running, blocked, awaiting approval, failed, and completed states must be immediately distinguishable and text-labelled.
5. **UX-CLI-5 — Results and administration:** apply the same system to Reports, History, Timeline, Knowledge Base, Settings, Diagnostics, and operational administration, including readable long-form output and structured diagnostic details.
6. **UX-CLI-6 — Final verification and parity:** perform a complete visual consistency and usability pass across every screen and workflow; fix terminal-size regressions, overflow, clipped text, focus visibility, inconsistent spacing/colors, localization layout issues, and fallback behavior. Verify the supported Windows and Kali terminal environments and capture representative screen-level regression evidence where practical.

### Visual acceptance criteria

- Every delivered screen uses the shared visual system; no milestone may introduce a one-off visual language.
- Navigation, active Project/Engagement context, page hierarchy, primary actions, focus, and status are recognizable and consistent across screens.
- Tables, forms, modals, empty/loading/error/success states, and destructive confirmations have intentional, tested presentation.
- Narrow and resized terminals do not hide critical context, policy decisions, task states, or available actions.
- English and Russian layouts remain usable and do not overlap or truncate essential controls.
- NO_COLOR/plain-text fallback remains understandable and semantically complete.
- Textual Pilot tests cover behavior and state; visual/snapshot or terminal-rendering checks are added where stable and useful. Manual Windows/Kali terminal qualification remains a release gate rather than being claimed from unit tests alone.

## Architecture and implementation constraints

- The CLI presentation layer calls shared application services/Core APIs; it does not directly implement planner logic, policy checks, task transitions, or persistence.
- Extract application services where the current monolithic CLI dispatcher prevents reuse. GUI and CLI call these services; neither calls the other.
- Interactive UI dependencies are presentation-only and optional to Core imports. Headless commands, API, Worker, and Core remain usable without a TTY or GUI/display server.
- **Textual is the required framework for the interactive Operator Workspace.** Do not treat the current `input()`-driven menu as the final TUI or mark a feature as UX-CLI complete merely because it is reachable through numbered prompts. The full-screen workspace must use native Textual screens, containers, tables/lists, forms, status bars, modals, focus management, reactive refresh, and keyboard bindings. The explicit argparse CLI remains a separate interface.
- Textual input must provide correct Backspace/Delete behavior, cursor movement, selection/editing, paste, multiline editing where needed, and visible focus/validation states. Raw control sequences such as `^H` must never be shown as ordinary input. Navigation must support arrows, Enter, Escape/Back, and discoverable shortcuts; color and semantic styling must respect NO_COLOR and terminal capability.
- Port existing Core-backed workflows into Textual screens incrementally while preserving their shared application services. A temporary compatibility adapter may keep an unported workflow available, but it must be visibly marked as legacy and cannot satisfy TUI parity or release acceptance.
- Keep the explicit command interface backward compatible while the interactive workspace is introduced. Deprecate only through a documented migration period.
- Never construct shell command strings for tool execution. Interactive actions submit validated typed inputs to Core and adapters.

## Acceptance gates

1. Bare `aptt` launches the interactive workspace only when stdin/stdout are TTYs; non-TTY invocation remains non-blocking and deterministic.
2. A user can create/select a Project and Engagement, configure independent campaign settings, and switch context without manually copying UUIDs.
3. Every implemented GUI workflow has an equivalent interactive CLI workflow and explicit non-interactive command/API contract where practical.
4. Core Planner entry-point selection, tool selection, missing-evidence follow-up, plan inspection, and Task Manager handoff work from the interactive CLI.
5. Task state/progress/events/artifacts remain consistent across interactive CLI, explicit commands, GUI, and API.
6. Scope, permissions, impact, approval, Stealth Strategy, audit, and emergency-stop behavior are enforced by shared Core services in both interactive and non-interactive modes.
7. Automated tests cover navigation, keyboard/input validation (including Backspace/Delete and paste), context persistence/isolation, cancellation/back behavior, TTY detection, non-TTY fallback, and Core state parity.
8. The interactive workspace is a real Textual application rather than a line-oriented `input()` loop; visual hierarchy, focus, responsive layout, modal/form behavior, and error presentation are covered by Textual pilot tests.
9. A workflow is counted as UX-CLI parity only after its Textual screen supports the same Core-backed actions, validation, cancellation, and result inspection as the explicit CLI.
10. Clean-install tests cover Windows and Kali terminal environments; headless operation does not require GUI packages, a display server, or an API listener.

## Delivery sequence

- **CLI-UX-1 — Foundations:** terminal capability detection, interactive launch contract, UI framework decision, shared application-service boundary, test harness.
- **CLI-UX-2 — Workspace shell:** navigation, dashboard, context selector, projects and engagements, guided engagement setup.
- **CLI-UX-3 — Assessment workspace:** Scope, evidence/assets/findings, Core Planner, lifecycle entry point, integrated tool browser.
- **CLI-UX-4 — Task workspace:** task queue, execution preview, approvals, progress/reconnect, cancellation/retry, events and artifacts.
- **CLI-UX-5 — Results and operations:** reports, timeline, diagnostics, settings, backups, adapter management, keyboard/help discoverability.
- **CLI-UX-6 — Parity and release:** GUI/CLI Core parity suite, accessibility/fallback, Windows/Kali packaging and clean-install qualification.

No delivery gate is complete merely because a menu or screen renders. Each gate requires working Core-backed behavior, negative/boundary tests, documentation, and CI evidence.

## TUI quality requirement — 2026-12-08

The existing numbered-prompt workspace is a transitional workflow adapter, not the finished TUI. It does not satisfy the visual, keyboard-editing, focus, or navigation requirements above and must not be described as a completed UX-CLI. Textual is selected as the implementation framework. Feature-parity accounting must distinguish Core workflow coverage from native TUI completion; a numbered menu entry alone is not evidence of TUI parity.

## Verified foundation status — 2026-12-07

The first workspace slice now has automated launch-contract coverage for TTY, non-TTY, and explicit help behavior. The tool catalog has searchable filters for identity/domain/action/platform/import format and a detail view that reports adapter availability and declared limitations. These are foundation capabilities only; the acceptance gates for persistent context, Core-backed Planner/Task Manager flows, progress recovery, accessibility, and Windows/Kali release parity remain open.


## Context persistence implementation note — 2026-12-07

The interactive workspace now persists only the selected Project and optional Engagement IDs in a user-local configuration file. The default location follows APPDATA on Windows and XDG_CONFIG_HOME (or ~/.config) on Linux. Set `APTT_WORKSPACE_CONTEXT_FILE` to isolate a workspace or choose another location. Writes use atomic replacement; POSIX files are created with owner-only permissions. This file contains no credentials or campaign policy. On startup, IDs are resolved against PostgreSQL and an Engagement is restored only when it belongs to the restored Project. Missing or malformed context is reported and cleared rather than silently selecting another Engagement.


## Scriptable active-context commands — implementation added (2026-12-07)

The command interface now exposes `aptt context show`, `aptt context use --project-id ... [--engagement-id ...]`, and `aptt context clear`. Selection validates that the Project exists and that an optional Engagement belongs to that Project. The commands operate on the same local context file as the interactive workspace. This provides a non-interactive automation path; human-readable selectors and a shared application service remain future work.


## Shared application context service — implementation added (2026-12-07)

The persisted context model and atomic local store now live in `vre.application.context_store`. `WorkspaceContextService` resolves stored IDs against Projects and Engagements, validates ownership on selection, repairs stale Engagement references, and exposes clear/select/restore operations. The interactive CLI and explicit `aptt context` commands both consume this service; the old CLI module remains a compatibility re-export. This service is the intended reuse point for the future GUI.


## UX-CLI-3 implementation slice — 2026-12-08

The native Textual workspace now has dedicated Core Planner and Tools views wired to the same Core services used by the explicit CLI. The Planner supports operation discovery across declared lifecycle entry points, operation-specific required-input collection, guided selection of engagement-owned network/web/SBOM/source-code reports and Kubernetes analyses, Core-verified ownership/integrity/target-context binding, automatic inclusion of reviewed Task artifacts, explicit missing-prerequisite/provider/forward-candidate explanations, analysis-only preview, persisted plan history and SHA-256 detail, tool selection, and ready-plan handoff that creates a Task without dispatching it. Task results and artifact integrity metadata are displayed; semantic artifact acceptance/rejection records an immutable review and grants only an allowed expected-evidence category.

The Tools view provides searchable catalog filtering across tool identity, domain, action, platform and import formats, plus integration/adapter capability and limitation details. Only the currently declared Nmap adapter exposes direct Task preparation; it validates the target, records the operator-selected Scope/impact context and submits a Task without treating an out-of-scope decision as a permission denial. Task creation and Worker start remain distinct actions in this dedicated Tools workflow. Catalog presence is never represented as execution support.

The slice includes English/Russian labels, shared component styling, responsive-width rules, keyboard shortcuts, and Textual Pilot coverage for missing inputs, ready plan generation, persistence/history, language switching, Task handoff without execution, artifact review, catalog search and unsupported execution states. Full GitHub Actions validation passed on 2026-12-08 in run #48130251293: 953 tests passed, Ruff passed, and the PostgreSQL schema, Windows installer, fuzz-smoke, and container-build jobs passed. Manual Windows/Kali terminal qualification and overall CLI/TUI parity remain open.

## Post-CLI-parity TUI development rule

After the CLI UX feature-parity milestone is accepted, all subsequent product capabilities must be delivered through both the explicit CLI and the interactive TUI in the same development slice. The TUI must not fall behind while new CLI-only commands accumulate. Both presentation layers must call shared application services/Core APIs; every new workflow requires tests for behavior and state parity across the two interfaces. This rule does not change the current priority: complete and qualify the existing CLI UX inventory first.


## UX-CLI-5 implementation slice — 2026-12-09

The native Textual workspace now includes dedicated Results and Administration views:

- **Reports & History:** engagement-scoped or global report history, report metadata and source SHA-256, readable result summaries, optional detailed JSON, and side-by-side comparison of two saved reports across hosts, services, findings, components, component research, and vulnerability candidates. Report records are loaded through the existing storage services.
- **Timeline:** active-Engagement event history with a validated 1–500 limit, event type/entity/actor summary, and full event provenance/details. No cross-Engagement event aggregation is exposed.
- **Knowledge Base:** offline category browsing, deterministic search, article reading, source provenance, and corpus validation. The view does not require an active Engagement and cannot mutate assessment state.
- **Settings:** language, default/dark/light theme, and detailed/compact result density persist in the existing user-local settings file. The schema remains version 1 and older language-only files load with defaults for the new settings.
- **Diagnostics:** read-only Python/platform/Textual/terminal/color-mode checks, database configuration/connectivity, PostgreSQL client availability, Knowledge Base availability, and registered adapter counts. Credential values and API tokens are never rendered.
- **Backups:** explicit **BACKUP** confirmation creates a PostgreSQL custom-format dump through pg_dump; the password is passed only through the child process environment, never command-line arguments. A separate pg_restore --list action verifies the archive without restoring it. In-place restore is intentionally not exposed as a casual TUI action because it is destructive and needs a dedicated recovery/confirmation workflow.
- **Adapter inventory:** registered capability maturity, declared execution support, supported actions/platforms, and executable discovery on PATH are visible. This is deliberately an inventory/availability screen, not an enable switch: the registry has no dynamic adapter activation contract, and catalog entries must never be represented as executable when no adapter exists.
- **Keyboard discoverability:** global shortcuts cover Dashboard, Projects, Engagements, Settings, Planner, Tools, Reports, Timeline, Knowledge Base, Adapters, Diagnostics, Help, and Quit. The Help view documents focus and navigation behavior.
- **Visual system:** result and administration screens reuse the same semantic surfaces, section hierarchy, table headers/focus states, detail panels, and spacing rules as the existing workspace. New labels and table headers participate in runtime English/Russian switching without resetting current Select values.

Automated Textual Pilot coverage exercises report history/comparison, timeline details, KB search/article/source/validation, persisted settings, adapter inventory, diagnostics, and backup confirmation. Backup service tests cover password redaction from argv, failed-dump cleanup, unsupported databases, existing destinations, and archive verification. The stage remains subject to full GitHub Actions validation and the existing manual Windows/Kali terminal qualification gate.


## Visual hierarchy and scroll affordances

The full-screen workspace uses persistent resting-state separation rather than relying on focus or hover to reveal structure. Each major workspace view is framed as a distinct panel; section headings use the APTT crimson accent; information/detail surfaces, editable forms, tables, and action groups use consistent graphite/crimson contrast. Focus remains an additional interaction state, not the only visual indicator of component boundaries.

The main workspace and navigation sidebar reserve a stable scrollbar gutter and use a visible one-cell scrollbar with a crimson thumb, darker track, and brighter hover/drag states. Scrollbars remain keyboard- and mouse-operable; the reserved gutter prevents content from shifting when overflow appears.

The Dashboard provides the primary campaign-start workflow and direct actions for Projects, Campaigns, Core Planner, and Tasks. Engagement creation exposes the campaign lifecycle entry point explicitly. The Planner remains the place to select an operation, inspect prerequisites, preview and save a plan; Task Manager is the place to approve/start eligible tasks and inspect their progress. Worker dispatch remains a separate operational control.


## Terminal palette and vertical sizing requirements

The operator workspace must not inherit cyan/teal or unrelated semantic colors from the user's terminal theme. The base palette is graphite with crimson/red accents; all normal, hover, focus, selected, disabled, success, warning, and error states must remain within the same red-team family while preserving readable contrast.

Data tables embedded in vertically stacked views must have bounded heights and must not consume the full remaining viewport by default. Long editors and detail sections must remain reachable through their own or the parent workspace scroll area. Campaign lists must not push campaign creation controls below the viewport without an accessible scroll path. Action groups must use flexible widths and remain operable in narrower terminal windows.


## Twelve-stage assessment navigator

The interactive workspace must expose the complete twelve-area assessment lifecycle through a dedicated, keyboard-operable stage menu. The menu is an index of independent capabilities, not a mandatory wizard: operators may enter any stage when its Engagement context, prerequisites, and evidence are available, and may revisit stages as new evidence appears.

For every stage, the menu must show its purpose, current implementation maturity, available shared-Core operations, and missing prerequisites/capabilities. Selecting a supported operation opens the existing Core Planner with that operation selected; the Planner remains responsible for prerequisite resolution, evidence binding, assessment-profile compatibility, impact checks, and plan preview. Saving a plan, handing it to Task Manager, operator approval/start, and Worker dispatch remain distinct transitions.

A stage with no implemented operation may open a related evidence or guidance workspace, but must be labeled as incomplete and must not expose a decorative action that appears executable. In particular, PoC Engineering must not imply that public PoC reference lookup is equivalent to PoC authoring, revision management, validation, repair, or exploit execution. Initial Access must not imply that the generic Task Manager is an exploit adapter or that an attempt creates a confirmed Access Context.

Acceptance requires all twelve stages to be discoverable, arbitrary entry to work without forcing earlier stages, stage-specific operation lists to match the Core registry, active Engagement context to be enforced before planning, unimplemented capabilities to be explicit, and all navigation/plan actions to reuse existing shared services without duplicating policy logic.

## Command-first CLI Shell (not a menu collection)

The persistent CLI Shell is a **real command-line shell with contextual convenience**, not a menu-driven GUI substitute. The goal is not to minimize the number of commands. The goal is to eliminate repetitive setup, unnecessary identifiers, and long repeated flag lists while retaining the expressiveness and speed of a proper CLI.

### Preserve the command interface

- Keep the ordinary CLI command tree, subcommands, useful arguments/options, help, nested completion, history, scripting, machine-readable output, and deterministic exit behavior.
- Do not replace commands with menus, remove advanced options, or force every operation through a wizard.
- Every supported one-shot command must also be callable from the persistent Shell through the same parser/dispatcher and Core services. The Shell must not fork command semantics or implement a second business layer.
- Users can choose direct commands, guided prompts, contextual pickers, or previews according to the task. Menus are optional aids for discovery/navigation, never the only way to operate.
- Keep ordinary `aptt <command> ...` invocations fast, non-interactive, backward-compatible, and suitable for scripts/CI. `aptt --help` and command help must not launch the Shell or TUI.

### Context removes repetition, not capability

- After `campaign open <name-or-selector>` (or an equivalent context command), show the active campaign/engagement in the prompt and resolve routine commands against that context.
- Reuse the active context's target selection, Scope/policy, assessment profile, operating mode, impact profile, strategy, and saved tool preferences when applicable and unambiguous.
- Do not make the user repeatedly type UUIDs, campaign IDs, engagement IDs, or the same long set of flags for every operation. Human-readable names and contextual selection are the normal path; explicit IDs remain available for scripting and diagnostics.
- Ask only for missing inputs that are genuinely required by the chosen operation. Do not ask the user to manually create internal Campaign/Engagement/Task/Plan/Evidence records just to run a normal workflow; create and link them through shared application services.
- Keep all existing explicit flags/options as deliberate overrides. Precedence is deterministic: explicit command arguments > active workspace/session context > user configuration > documented defaults. Display the effective values in previews where they affect an action.
- Context is visible, persistent according to user settings, and explicitly switchable/clearable. Never silently change the active engagement or carry Scope, authorization, credentials, approvals, or policy across engagement boundaries.
- Entering a standalone stage remains possible without a campaign. Campaign context is a convenience for coordinated work, not a prerequisite for all commands or tools.

### Illustrative usage

```text
$ aptt
aptt> campaign open internal-audit
aptt[internal-audit]> stages open reconnaissance
aptt[internal-audit/reconnaissance]> scan
aptt[internal-audit/reconnaissance]> findings
aptt[internal-audit/reconnaissance]> tools run nmap
```

These command names illustrate the intended interaction only; the canonical names must come from the implemented command registry. The same actions must remain available through one-shot commands and explicit options. The Shell must not require menu navigation to execute them.

### Launch contract

- Bare `aptt` in a TTY offers the existing interface selector: TUI or CLI Shell.
- `aptt tui` and `aptt shell` launch the selected interface directly.
- `aptt <command> ...` continues to run the ordinary CLI command directly.
- In non-TTY environments, bare launch must not block for interactive input.
- Startup banners are limited to the already specified `info` and interactive interface entry points; ordinary help and one-shot commands remain concise and fast.

### Acceptance tests

1. The Shell can execute the same registered commands and options as one-shot CLI, with equivalent results and exit semantics.
2. After opening a campaign, routine commands resolve the active context without repeated internal IDs or repeated configuration flags.
3. An explicit flag overrides the contextual value and the effective configuration is visible in the operation preview.
4. The Shell can execute commands directly without entering a menu or wizard.
5. Guided input is invoked only for missing required values or by explicit user choice; it preserves already entered values on validation errors.
6. New Core operations are exposed through shared registration/dispatch mechanisms, not duplicated Shell-only implementations.
7. Existing one-shot CLI, help, CI/headless, TUI, and Shell launch paths remain independently tested.



### CLI Shell syntax palette

- Untyped text and argument values use warm cream (`#f2ead8`).
- Recognized command and subcommand tokens use clearly visible light green (`#9BE6A8`), never muted olive or swamp green.
- Invalid command tokens use bright red; options retain a neutral warm tone.
- The prompt may use the APTT crimson accent without tinting the operator's typed arguments red.
- Palette behavior is covered by automated tests so future theme changes cannot silently regress it.


### Per-tool option configuration

Every integrated external tool must expose a discoverable, documented option schema to both CLI Shell and TUI. APTT must not reduce tool configuration to a small fixed set of presets or an opaque free-form command string.

For each supported option, the interface must show:
- the exact native flag or argument (for example, Nmap `-sV`);
- a concise, accurate description of what it does;
- value type, accepted values/range, defaults, and whether a value is required;
- compatibility/conflicts with other options and the selected scan profile;
- operational impact, privilege requirements, and any scope/approval implications where relevant.

Operators must be able to combine documented options, edit their values, enable/disable boolean flags, and provide additional custom arguments when supported. Presets are starting points, not ceilings; explicit options override preset defaults predictably. The final argv preview must show the exact argument vector APTT intends to execute, with no shell-string interpolation.

Nmap is the reference acceptance example: operators can enable or disable `-sV` (service/version detection), `-sC` (default NSE scripts), `-O` (OS detection), choose `-p` ports/ranges, timing template `-T0`–`-T5`, and configure `--script` selectors. Each control must explain the flag and validate its value before execution. The same interaction model must scale to every subsequently integrated tool.

CLI Shell requirements:
- `tools configure nmap` (or an equivalent discoverable command) opens an interactive option editor without losing the normal command-oriented workflow.
- The same options remain directly expressible through command arguments/config profiles for scripting and automation.
- A saved per-tool profile can be reused by subsequent runs and scoped to the active campaign when appropriate.
- Missing required values are prompted for; already configured values are not repeatedly requested.
- Help/completion expose option names, aliases, value syntax, and descriptions.

TUI requirements:
- Tool details provide grouped, searchable options with descriptions, defaults, validation, and contextual help.
- Boolean flags use explicit toggles; enumerations use selectors; numeric/string/list values use suitable editors.
- Profile selection pre-populates controls, while operators can change individual flags and inspect the resulting command preview.
- Both interfaces call the same option schema, validation, profile resolution, and command builder; neither may maintain a separate tool-argument implementation.

Execution requirements:
- Build an argv vector, never a shell command string.
- Reject invalid values, unsafe argument injection, unsupported flags, and incompatible combinations before launch.
- Preserve Scope decision provenance, operator-selected impact context, explicitly configured approvals, execution limits, output capture and evidence provenance. Scope decisions remain advisory and must not block an operator-selected action.
- Display the effective configuration and exact argv preview before execution. Do not add a confirmation solely because a target is outside a Scope allowlist; explicit operator intent is sufficient unless the operator configured an approval requirement.
- Record the selected profile, effective options, tool version, argv, exit status, stdout/stderr, and resulting evidence in run history.

Acceptance tests:
1. Every executable adapter publishes option metadata consumed by both CLI Shell and TUI.
2. Nmap `-sV`, `-sC`, `-O`, ports, timing, and NSE script options are independently configurable and accurately described.
3. Explicit options override profile defaults without duplicate/conflicting flags.
4. Invalid values and unsupported arguments are rejected before process launch.
5. The preview matches the exact argv passed to the process runner.
6. Saved profiles restore options without requiring repeated flag entry.
7. CLI Shell, TUI, and one-shot CLI resolve options through the same shared schema and builder.


## Tool-option schema implementation progress — 2026-12-15

The shared tool registry now carries typed native-option metadata. The Nmap capability declares documented controls for `-sV`, `-sC`, `-O`, `-p`, `-T0`–`-T5`, and `--script`, including descriptions, defaults, accepted values, conflicts, impact, and privilege metadata. The Nmap adapter accepts explicit service-version, default-script, OS-detection, custom NSE, port, and timing options, rejects invalid boolean values and conflicting script selectors, and avoids duplicate flags already supplied by a profile.

The regular CLI and CLI Shell command grammar expose:
- `aptt tools options nmap` (or `--json`) to inspect the option schema;
- `aptt tools preview nmap --target ...` with explicit flags to validate settings and print the exact argv JSON array without executing the tool.

The TUI Tools view now exposes automatic/profile-default, disabled, and enabled states for `-sV`, `-sC`, and `-O`, a live exact-argv preview, and schema-backed option descriptions in the selected-tool details. Explicit flag choices are forwarded through Task input and Worker execution: enabled adds the native flag, disabled removes profile defaults where applicable, and automatic preserves profile defaults. For `-sV`, automatic also preserves the existing post-discovery enrichment behavior for profiles that do not already include version detection. Custom NSE selectors are passed into the queued Task input for every supported profile. The CLI Shell now also offers a human-readable active Engagement/Project prompt, root-level completion for shell built-ins, and `help <command> <subcommand>` while retaining the regular argparse command surface.

This is an initial shared-schema and Nmap interaction slice, not completion of the full requirement. Remaining work includes persisted per-tool profiles, a generic option editor for every executable adapter, full value editors for all Nmap options in both interfaces, and end-to-end CLI Shell/TUI parity tests for profile resolution and execution. Do not treat the tool-option milestone as accepted until those criteria pass CI and manual Windows/Kali terminal qualification.


## Independent lifecycle-stage entry in CLI Shell

The persistent Shell supports `stage <stage_id>` to open any lifecycle stage and `stage <stage_id> plan` to launch guided Core planning. The Shell reuses the active campaign context when one exists; otherwise, the stage entry prepares a standalone assessment context. The guided planner lists registered operations for the selected stage, accepts a number or operation name, selects an entry point when needed, and prompts for required inputs. It must not require manual UUID entry or JSON construction. Planning remains separate from Task creation, approval and Worker execution; the shared Core policy gates remain authoritative.

All twelve stage identifiers remain stable. Engagement Setup routes to campaign setup; every other stage exposes its currently registered Core operations. A stage may be independently enterable even when its full execution workflow is not yet implemented.


## Guided Task handoff from a lifecycle stage

The CLI Shell supports `stage <stage_id> task` after a plan has been saved. It lists ready plans for the active stage and current Engagement, lets the operator select a plan by number or name, derives the supported Worker tool and target from the saved plan, and prompts for third-party status and approval requirements. It creates a Task with an internally generated idempotency key; the operator does not enter plan, engagement or task UUIDs. Task creation never starts the Worker. Only currently mapped Worker operations (Nmap, Subfinder, dnsx, HTTPX and Nuclei) are offered; research-only operations remain available for manual review until an execution adapter is implemented.


## Task Manager shortcuts

The CLI Shell provides `task list`, `task start`, `task approve`, `task cancel`, `task retry`, `task show` and `task events`. These commands use the active Engagement, list eligible Tasks by number/name, and keep Task UUIDs internal. `task start` performs the explicit operator-start transition; `task approve` is available only when the Task was explicitly created with an approval requirement. A queued Task may be claimed by an available Worker. No Task action is inferred from merely creating a plan or Task.
