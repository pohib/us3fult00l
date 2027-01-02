# Automated Penetration Testing Toolkit (APTT) — Product Definition

> **Current implementation status:** see [current-state audit](current-state-audit.md), audited against `main` at `dc3bfca7af1fa2c9b7e69b47ddbd62593f628904` on 2026-12-31. The latest CI qualification is [run 52820851383](https://github.com/pohib/us3fult00l/actions/runs/52820851383): Quality, PostgreSQL Schema, Windows Installer, Fuzz Smoke and container-build jobs passed; GUI and scheduled fuzz jobs were skipped by design. This roadmap defines the target and acceptance criteria; historical implementation notes below do not override the current audit.

APTT is planned as a standalone, integrated platform for authorized penetration testing and security assessment. It is not limited to vulnerability lookup: it coordinates the assessment lifecycle from engagement setup and reconnaissance through vulnerability research, PoC engineering, initial access, internal assessment, privilege-escalation research, persistence assessment, post-exploitation research, lateral-movement research, cleanup, and reporting.

The product consists of a shared deterministic Core, a graphical application (APTT GUI), a command-line application (APTT CLI), an optional local API, persistent project/engagement storage, background task processing, terminal/session management, and a pluggable tool-integration layer. GUI and CLI are first-class clients of the same Core and data model; neither may implement a separate analysis pipeline. Starting the GUI or CLI must not implicitly start an HTTP server. The Core and ordinary CLI workflows must work in-process without an API listener; `aptt serve` explicitly starts the optional API for integrations and future LLM clients.

### Product identity and operating principles
- Product name: **Automated Penetration Testing Toolkit**; short name: **APTT**.
- Canonical CLI executable: `aptt`; Python distribution: `automated-penetration-testing-toolkit`; Python import package: `aptt`. The `aptt` namespace is the public package; a small compatibility bridge temporarily delegates to the existing implementation namespace while internal modules are migrated.
- Use APTT consistently in application metadata, package metadata, CLI help/errors, API metadata, environment variables, default database names, documentation, tests, CI, and user-facing messages. Any temporary compatibility alias must be explicitly documented and must not remain the canonical interface.
- APTT is an orchestration and research platform. Specialized external tools perform domain-specific collection and testing; APTT manages scope, assets, evidence, analysis, workflow state, follow-up planning, and reporting.
- The standalone Core must remain fully useful without an LLM, Open WebUI, remote agent, or permanent network listener. LLM integration is an optional client layer and is implemented last.
- Separate recommendation, queued task, attempted action, observed result, diagnostic confirmation, actual access, and confirmed impact. Never promote an unverified hypothesis into a fact.
- Preserve provenance and traceability from engagement scope and source artifact through normalized evidence, finding, PoC revision, task, validation result, and report.

### Unified Core, GUI, CLI, and persistent workspace
### Project, engagement, target, and investigation workspace model

APTT uses a **project-first workspace**, not one independent chat per target. The GUI may use familiar chat-style tabs and persistent workspaces, but project and engagement records—not chat transcripts—are the authoritative source of assessment state.

#### Hierarchy and ownership
- **Workspace / local profile:** the operator's local APTT environment, preferences, connected tool adapters, secure credential references, and access-controlled project catalog. A workspace is not itself a pentest or authorization boundary.
- **Project:** the durable top-level folder for one assessed organization, product, environment, or coordinated assessment effort. It contains project metadata, notes, reusable non-secret context, linked engagements, shared asset identities, historical reports, and project-level activity. Projects can be archived/exported independently.
- **Engagement:** one assessment campaign within a project. It owns objectives, assessment profiles, entry points, technical Scope inclusions/exclusions, permitted action categories, time windows, operating mode, execution-impact profile, task policies, visibility settings, and engagement-specific evidence/coverage. Legal permission is the operator's responsibility; APTT does not collect or confirm legal authorization. A normal new pentest creates a new project and its first engagement; a repeat assessment or a later campaign against the same environment may create another engagement inside the existing project.
- **Targets and assets:** targets are operator-supplied starting references and scope objects; discovered assets are normalized entities linked to evidence and one or more engagements. One engagement may contain many targets and assets, and one asset may be referenced by multiple engagements without merging their authorization or evidence state.
- **Assessment profile:** Black-box, Gray-box, White-box, or Hybrid describes the information/access and evidence model available to the assessment; it is independent of the operating mode and execution-impact profile. Hybrid combines externally observable Black-box evidence with available internal/privileged White-box evidence while preserving provenance, confidence, and contradictions. Profiles may differ by asset or workflow inside one engagement.
- **Operating mode:** Manual, Assisted, or Automated describes how APTT proposes, queues, and carries out eligible work. It does not change authorization or grant additional permissions.

#### Operating modes (independent of Scope and impact)
- **Manual:** APTT performs analysis and prepares recommendations/previews, but each task must be explicitly initiated by the operator. No automatic task chaining or execution.
- **Assisted:** APTT analyzes evidence gaps, proposes an ordered plan, prepares task parameters and previews, and may coordinate approved task sequences. The operator approves tasks or an explicitly reviewed batch before execution; the system pauses for missing inputs or decisions.
- **Automated:** APTT may plan, enqueue, schedule, and execute operator-selected tasks without per-task confirmation. It pauses only for genuinely missing technical inputs/credentials, unresolved target identity that requires an operator choice, task-state errors, or user-configured resource limits. Scope/impact/profile metadata and policy mismatches are advisory; they do not deny an operator-selected action. The operator controls the assessment and is responsible for its legality and consequences.
- The selected mode is persisted on the Engagement and shown in every task preview, queue entry, audit event, and report. Task-level overrides may make an operation more conservative (for example, require manual handling); they must not silently widen permissions or bypass policy.
- Mode changes are versioned/audited and affect future work. Running tasks retain the effective mode/policy snapshot under which they were queued and are revalidated before execution.
- Operating mode controls workflow automation only; it does not impose product permission gates. User-selected time/rate/resource limits and an explicit risk confirmation before executing a generated Exploit PoC remain available; Scope and impact are recorded as context.
- **Execution-impact profile:** persisted enum `passive`, `low_impact`, `active`, or `intrusive`; describes intended operational impact and is independent of assessment profile, operating mode, and Scope mode. It is descriptive planning/provenance metadata, not a permission gate. The operator chooses the impact and actual tool parameters.
- **Assessment workspaces / contextual tabs:** GUI tabs are views into project, engagement, target/asset, finding, PoC, task, evidence, attack-path, terminal, or session records. Tabs are not independent assessment containers and must not create duplicate scope or divergent state.
- **Investigation threads / chat sessions:** optional conversational or analyst-notes threads may be attached to a project, engagement, target, finding, task, or PoC. They retain their own messages and context references, but never become the sole storage for commands, evidence, scope, approvals, task results, or technical conclusions. A chat thread cannot broaden scope or authorize an action.

#### Continuity across assessment stages
- External reconnaissance, vulnerability research, PoC work, initial access, internal reconnaissance, privilege-escalation research, persistence assessment, post-exploitation research, lateral-movement/pivot research, cleanup, and reporting remain linked to the same engagement when they are part of the same authorized campaign.
- If an initial target leads to a confirmed shell/session on that host, APTT adds an Access Context and new evidence to the existing engagement. Internal hosts, identities, services, and trust relationships discovered from that context are added to the same engagement's asset graph with source and Scope-match metadata; the operator decides which discovered targets to assess next.
- Horizontal movement to another in-scope asset is represented as a candidate or confirmed transition within the same engagement and attack-path graph. A new target, session, or privilege level does not require a new project or chat. Each new access transition receives its own evidence, task lineage, and Access Context.
- Create a separate engagement when the authorization, rules of engagement, time window, objectives, or assessment campaign materially differ. Keep it in the same project when it belongs to the same assessed environment; use a separate project for an unrelated customer/product/environment or when isolation is required.
- Support multiple concurrent engagements in one project, multiple targets per engagement, multiple Access Contexts per asset, and parallel contextual tabs without mixing authorization boundaries.

#### Independent stage entry and standalone assessments (mandatory product behavior)

A lifecycle stage is an independently usable entry point, not a step in a required campaign-creation wizard. **An operator must be able to open any of the twelve stages and perform the supported work there without first creating a Project, Engagement, Campaign, or Task manually.** Campaigns are optional containers for coordinated multi-stage work; they are not prerequisites for using APTT.

- From Stage Hub, an operator can enter any stage directly, regardless of whether earlier stages were run. The interface must not redirect the operator into a Recon-first flow or require completion of prior stages.
- When a standalone stage needs persistent context, APTT prepares that context automatically through shared application/Core services. It may create or reuse the appropriate internal assessment/workspace records, but routine users must not be forced to understand or manually create implementation entities such as Project, Engagement, Campaign, Plan, or Task just to start an operation.
- Ask only for inputs genuinely required by the selected operation. For example, a target may be requested when no suitable target is known; vulnerability research may start from an operator-supplied asset or imported evidence; internal stages may start from an explicitly supplied Access Context or imported internal inventory. Missing prerequisites are explained at the operation level and can be supplied/imported without running earlier stages.
- Reuse operator preferences and saved assessment profiles, tool defaults, timeouts, rate/concurrency limits, and other non-secret configuration. Sensible defaults must make a first supported action straightforward; advanced configuration remains available but optional. Never silently reuse another assessment's authorization, Scope, credentials, approvals, or policy.
- Standalone assessments and campaign workflows must use the same domain models, Core services, policy checks, task lifecycle, evidence storage, and provenance rules. Do not build a parallel standalone engine or a second set of campaign-only operations.
- A campaign can be created at any time and can reference/link prior standalone assessment work and evidence without copying records or losing source lineage. It can define a custom route, skip/repeat/revisit stages, and include only the work the operator chooses.
- The Global Tools Catalog remains available from every stage and outside campaigns. A tool must not be hidden merely because its nominal lifecycle phase differs from the current stage.
- Stage entry and context preparation do not mean silent execution. Before dispatch, APTT validates technical target syntax/identity, required inputs/evidence/credentials, Task state and configured execution limits. It displays Scope, impact, operating mode and Stealth Strategy as operator-selected context; no extra confirmation or denial is added solely because a Scope rule does not match.
- CLI Shell and TUI must expose the same standalone-entry, campaign, stage-navigation, and global-tool capabilities. Neither interface may force the campaign setup flow for standalone work.

Acceptance criteria:
1. From a clean local workspace, each of the twelve stage entries can be opened without a manually created campaign or task.
2. A supported operation can be prepared from only its minimum required input, with defaults applied and optional advanced settings available.
3. No stage is blocked solely because an earlier stage was not completed; missing operation-specific evidence is shown as a resolvable prerequisite.
4. Standalone results, tasks, findings, and evidence are persisted through the same Core/storage paths as campaign work, with complete provenance and isolation.
5. Existing standalone work can be linked into a campaign without duplicating artifacts or changing their provenance.
6. All global tools remain discoverable independently of campaign/stage navigation.
7. CLI Shell and TUI tests prove equivalent access and behavior for these workflows.

#### GUI interaction model
- Provide a project catalog with create/open/archive/duplicate-template/export/import actions and recent projects.
- Opening a project presents a project overview and an engagement selector. Opening an engagement enters its persistent workspace with tabs such as Overview, Scope, Targets & Assets, Reconnaissance, Findings, PoC Lab, Tasks, Sessions, Attack Paths, Evidence, Activity, and Reports.
- Allow multiple project/engagement/entity tabs and restore them after restart. Each tab must display its project and engagement context clearly; prevent accidental actions against a different engagement after switching tabs.
- A target/asset detail view contains related services, evidence, findings, tasks, access contexts, relationships, and activity. It is a contextual view, not a separate project.
- Provide breadcrumbs and a persistent project/engagement switcher. Global search can navigate across projects only when permitted, while all actions remain bound to an explicitly selected engagement.
- Chat-like interaction is optional and supplemental. If enabled later, its thread context must be explicitly selected and visible; commands/results are converted into normal APTT task/evidence records rather than remaining only in chat history.

#### Data isolation and lifecycle
- Enforce project and engagement ownership on every persistent record and API operation. Engagement-specific scope, authorization, credentials context, approvals, and task policies must never be inherited implicitly from another engagement.
- Shared asset identity/correlation may link records across engagements, but evidence provenance, authorization decisions, finding status, and access transitions remain engagement-scoped unless an explicit reviewed merge operation is provided.
- Archive/close operations preserve records and audit history. Deletion, when supported, requires explicit confirmation, dependency review, and defined retention behavior.
- Project and engagement identifiers must be stable, globally unique within the workspace, and included in deep links, exports, task provenance, and audit events.
- Acceptance tests must prove that a shell on target A, internal discovery, privilege escalation, and a confirmed lateral transition to target B remain visible in one engagement; a second engagement in the same project has independent scope and approvals; and switching projects/tabs cannot leak or mutate another engagement's state.

- **APTT Core:** owns domain models, engagement/scope validation, evidence ingestion and normalization, asset inventory, correlation, vulnerability research, PoC lifecycle state, attack-path graph, deterministic research planning, task orchestration contracts, and report generation.
- **APTT GUI:** provides an integrated workspace for engagement setup, target/scope management, asset and network views, scan/import history, findings and CVEs, PoC references and revisions, validation evidence, task queue, managed terminals, access contexts, internal research, attack paths, cleanup tracking, and report generation. Long-running work must show persisted progress and survive UI reconnects.
- **APTT CLI:** provides equivalent core workflows for automation and power users: create/list/open engagements, configure scope and profiles, import scanner/evidence files, run analysis, inspect assets/findings/PoCs, request follow-up plans, manage task/recommendation states, inspect history, export reports, and invoke supported tool adapters. CLI and GUI must share the same Core services and persistent data.
- **Local API:** exposes versioned operations for external integrations and the optional LLM layer. It is an explicitly started, optional service; GUI and CLI must use shared Core services directly where appropriate and must not require a local HTTP server for normal operation. API availability must not be required for direct Core/CLI operation.
- **Shared storage:** persist projects, engagements, scope and exclusions, assets, services, identities, raw artifacts, normalized evidence, findings, CVE research, PoC metadata/artifacts/revisions, access contexts, tasks, terminal/session metadata, attack-path edges, cleanup records, and reports. Use migrations and preserve existing user data when schemas evolve.
- **Background workers and terminal management:** long-running supported tasks run through the local task/worker subsystem, independently of whether the optional HTTP API is running; terminal output, exit state, artifacts, and task links are retained. Local tool terminals, remote authenticated sessions, and access contexts are distinct entities.
- **Functional parity:** every core workflow exposed in GUI must have a documented CLI/API equivalent where practical; client-specific presentation must not change analysis results or finding state.

## CLI Functional Parity & Automation

The CLI is a complete first-class interface to APTT Core, not a reduced maintenance utility or a subset of GUI features. Functional parity is defined at the Core workflow/capability level; GUI and CLI may differ in presentation and interaction style, but neither may own exclusive business logic. Its interactive operator workspace is a separate first-class requirement: routine work must be guided and context-driven, not dependent on memorizing subcommands, repeatedly entering UUIDs, or hand-authoring JSON. See [the CLI interaction specification](cli-ux-spec.md). The interactive CLI has since grown substantially beyond the initial foundation: the persistent CLI Shell reuses the regular argparse command tree, and the Textual workspace exposes guided Project/Engagement, Scope, assets, evidence, findings, Planner, tools, Tasks, reports, diagnostics and stage navigation workflows. The current command/UX inventory and its verified gaps are maintained in [cli-ux-coverage.md](cli-ux-coverage.md); the current repository-wide maturity snapshot is [current-state-audit.md](current-state-audit.md). Do not use the historical foundation description below as a statement of current implementation status. The 2026-12-19 CLI/TUI audit records the implemented operation-level argv/configuration, Task/use pickers, post-handoff Worker guide, partial-output diagnostics and read-only manual-import workflows. Remaining Stage 1 exit gates are full CI, physical-terminal qualification on Windows/Kali, and one clean PostgreSQL deployment smoke; GUI parity is deliberately deferred until the standalone APTT product is complete.

The CLI is also a complete headless operating surface for authorized penetration-testing engagements: an operator must be able to run the supported end-to-end lifecycle from the terminal without opening or installing the GUI. This does not make the CLI a separate pentest engine or duplicate product. CLI, API and workers use the same Core services, project/engagement records, advisory Scope metadata, evidence, tasks and results. The term **standalone CLI executable** describes its independently launchable/installable binary and lack of a GUI/display dependency; it does not mean an isolated implementation or a limited command wrapper.

- Every supported Core operation must be reachable through the CLI, including project and engagement lifecycle, scope/authorization, entry-point intake, discovery, asset inventory, evidence import/inspection, findings/CVE research, PoC discovery/generation/review/validation/repair, task orchestration, terminal/session and Access Context management, attack-path research, cleanup/recovery, and reporting.
- Provide commands for project and engagement create/list/open/close/archive/export/import; target and asset management; scope review and policy simulation; evidence ingestion; analysis/planning; task approval/queue/status/log/artifact retrieval/cancel/retry; findings and PoC lifecycle; session inspection and explicitly approved session operations; reports; configuration; diagnostics; backup/restore; and adapter management.
- Support a polished interactive operator workspace and non-interactive scripting/CI workflows as two equal surfaces over shared application/Core services. Bare `aptt` opens the workspace only in a TTY; non-TTY invocation remains non-blocking. Provide stable machine-readable JSON output (and documented YAML/JSON configuration input where appropriate), deterministic exit codes, quiet/verbose modes, structured errors, pagination, filtering, and output formats suitable for piping.
- Provide context-first navigation: choose Project/Engagement once, display the active context, and inherit its independently configured Scope, Operating Mode, Assessment Profile, Execution-Impact Profile, and Stealth Strategy. UUIDs remain available for diagnostics and scripting but are not routine interaction requirements.
- Provide guided setup and validated pickers/forms for campaign configuration, Planner entry points, integrated tool selection, task inspection/handoff, and report/evidence browsing. Saving a Core plan must remain distinct from Task Manager handoff.
- The interactive Engagement editor must expose every persisted Stealth Strategy field on both creation and revision, including scheduling windows, defender awareness, expected telemetry, detection objectives, stop conditions, and recovery planning; version history remains append-only.
- Keep the terminal workspace presentation-only. It must invoke the same Core services and policy gates as GUI/API/explicit CLI commands; no CLI-only business logic or policy bypass is permitted.
- Treat keyboard navigation, discoverability, terminal resizing, accessibility, NO_COLOR/plain-text fallback, contextual errors, real task progress/reconnect, and safe secret masking as acceptance criteria, not polish deferred indefinitely.
- Commands must support selecting an explicit project and engagement or resolving them from a configured working context. Destructive or intrusive operations must display the exact project, engagement, target, action, scope decision, approval state, and impact before confirmation.
- Expose the same task states, evidence, findings, PoC revisions, session states, coverage, audit records, and reports as the GUI. A change made through CLI must be visible in GUI and vice versa.
- CLI must support headless operation without launching GUI and without requiring an LLM. Core library/API availability and GUI installation must not be prerequisites for ordinary CLI analysis and supported local workflows.
- No CLI flag, environment variable, configuration file, or scripting mode may falsify audit records, bypass project/engagement data isolation, expose stored credentials, or suppress configured resource limits and cancellation. Scope/impact metadata is operator-controlled context, not a product permission gate.
- Document command syntax, exit-code contract, JSON schemas, configuration precedence, compatibility policy, examples, and migration behavior. Maintain backward compatibility for documented commands or provide explicit deprecation periods.
- Acceptance: automated parity tests exercise every supported Core use case through CLI and GUI-facing Core services, compare resulting persistent records/states, and verify policy-denied operations remain denied in non-interactive mode.

### Task dependency orchestration

- Persist same-Engagement prerequisite edges in PostgreSQL with cycle prevention and immutable task-event lineage.
- Worker dispatch selects only tasks whose prerequisites succeeded; failed prerequisites remain visible as an explicit operator recovery condition rather than being silently replayed.
- The API exposes per-task prerequisites and a bounded Engagement task graph; the CLI exposes `tasks dependencies` and `tasks graph`; Task Manager displays graph readiness and allows operators to attach prerequisites before dispatch.
- Graph reads are bounded to 5,000 tasks and fail closed rather than returning a silently truncated graph.
- Acceptance covers cross-Engagement isolation, cycles, pre-dispatch mutation rules, readiness/failed-prerequisite states, Worker selection, API/CLI/TUI parity, and negative input handling.

## API Functional Parity & Versioning

The local API is a stable, versioned first-class interface to shared Core services, not a separate implementation of assessment logic.

- Publish versioned API contracts for all supported Core operations used by GUI, CLI, integrations, and future optional clients. GUI/CLI may call Core services directly where architecturally appropriate, but behavior and schemas must remain equivalent.
- Cover project/engagement CRUD and selection, scope/authorization, targets/assets, discovery, evidence, findings, CVE/PoC lifecycle, task orchestration, Access Contexts/sessions, attack paths, cleanup/recovery, reports, audit, configuration, and adapter capability discovery.
- Define stable request/response schemas, pagination/filtering, idempotency for retryable mutations, structured errors, optimistic concurrency/version checks, and explicit API compatibility/deprecation policy.
- Long-running operations return durable task identifiers and expose progress, cancellation, logs, artifacts, and final outcomes; API disconnects must not cancel or lose persisted work unless explicitly requested.
- Authenticate local/API clients, enforce authorization and project/engagement isolation, rate limits, request-size limits, secure transport when exposed beyond loopback, and auditable access. LAN exposure is disabled or restricted by default until configured securely.
- API input is untrusted. Revalidate exact target, scope, action category, approvals, credentials references, and policy version at the Core execution boundary.
- Acceptance: contract tests cover every supported operation, schema compatibility, authentication/authorization, cross-project isolation, idempotency, task recovery, and parity of resulting state with CLI/GUI workflows.

## Tool Integration Layer — execution and evidence contract

The Tool Integration Layer is the shared boundary between deterministic APTT Core planning and external pentest/scanning/research tools. It is an architecture requirement, not a claim that the catalogued tools are executable integrations.

- **Tool Registry:** versioned capability manifests describe domain, action, platform, supported versions/options, installation/probe method, prerequisites, authentication, input/output formats, evidence produced, impact category, import-only/planning/execution maturity, and compatibility constraints. A catalog entry must never imply that a binary is installed or an adapter is executable.
- **Tool Adapters:** independently testable adapters translate validated Core task specifications into tool-specific argv/API requests and normalize tool-specific failures. Adapters must not implement independent scope, approval, or engagement policy.
- **Dispatcher / execution boundary:** validate the selected adapter, exact target syntax, arguments, version constraints, technical prerequisites, configured resource/time/output limits, cancellation and redirection immediately before execution. Persist Scope/impact/operating-mode context and show mismatches as advisory metadata; do not deny an operator-selected action solely because of that metadata.
- **Result normalization:** convert raw output into canonical assets, services, observations, findings, CWE hypotheses, CVE candidates, task artifacts, and evidence references while retaining the original raw artifact and parser/version provenance. Parsing failure must remain visible and must not silently discard raw output.
- **Evidence provenance:** retain tool and adapter identity/version, exact redacted invocation, target and engagement, start/end timestamps, exit status, cancellation/timeout state, raw artifact hash, parser version, normalized records, and links to originating task and policy decision.

- **CWE mapping:** derive CWE candidates independently from CVE research using tool-provided identifiers, structured rule metadata, reviewed deterministic mappings, or evidence-based analysis. Store mapping source, rationale, confidence, evidence, alternative explanations, and missing validation data. A tool does not need to emit CWE IDs for APTT to classify evidence; no CWE label alone proves exploitability.
- **CVE correlation:** correlate component identity, product/version/build, CPE/PURL, vendor advisories, patch/backport status, NVD/CISA KEV and exploit references. Preserve applicability confidence and distinguish a CVE candidate from a confirmed affected deployment.
- **PoC integration:** support discovery/import, provenance retention, static review, target/context binding, generation, execution, runtime validation, diagnosis, and PoC revision through the shared PoC lifecycle. CVE-driven and CWE-driven PoCs remain independent generation paths; all PoC origins use the same execution policy boundary. Repeated validation after changes to the assessed environment belongs to a subsequent pentest assessment, not a remediation workflow.
- **Planner feedback:** after each result, update engagement evidence and coverage, recompute missing prerequisites, deduplicate follow-up tasks, and request only the next useful evidence. The deterministic Core Planner—not the LLM or GUI—chooses commands and parameters.
- Initial integration candidates include Nmap, Nuclei, Metasploit Framework, sqlmap, OWASP ZAP, Burp Suite, and domain-specific platform tools. CVE research sources include NVD, CISA KEV, vendor advisories, Exploit-DB, GitHub metadata, Metasploit modules, and Nuclei templates. Availability, licensing, version compatibility, and execution maturity must be validated per adapter/source.
- Acceptance requires contract tests for supported versions/options, malformed output, timeout/cancellation, redaction, advisory Scope mismatches that do not block dispatch, provenance/hash integrity, parser failures, CWE/CVE separation, and planner feedback. Unsupported adapters must remain explicit no-match states rather than fabricated commands or assumed capability.

### Scanner-first analysis strategy (no standalone SAST/DAST/SCA requirement)

APTT is an orchestration, evidence, and vulnerability-intelligence platform. It is **not required to implement or maintain full first-party SAST, DAST, SCA, secrets-scanning, or IaC-scanning engines**. Mature specialist tools already perform those analyses; APTT integrates their results and coordinates the next assessment steps.

- **External scanner output is a primary evidence source.** Support stable interchange formats where available (especially SARIF 2.1.0 for SAST/security findings and CycloneDX/SPDX for SBOM/component inventories) plus native formats for important tools such as Semgrep/CodeQL, Trivy, Grype, OSV-Scanner, ZAP, Burp Suite, Nuclei, Nessus, and OpenVAS.
- **Preserve provenance.** Import adapters retain the original artifact and hash, scanner identity/version when supplied, rule/check identifiers, severity/confidence metadata, CWE/CVE identifiers, source coordinates or affected component/version, references, code-flow/related-location context where supplied, and parser version. Normalize without discarding scanner-specific context.
- **CWE Intelligence is scanner-agnostic.** It consumes scanner-provided CWE identifiers and rule metadata, but may also derive CWE hypotheses from DAST/runtime observations, other tool evidence, manual findings, and reviewed deterministic mappings. It remains independent of CVE matching.
- **CVE Intelligence is component-evidence driven.** It primarily consumes SBOM/SCA and component inventory evidence (PURL, CPE, ecosystem, product, installed version, fixed version, vendor/build context) and correlates it with advisories, NVD, CISA KEV, vendor backports, and exploit references. A SAST finding mentioning a CVE is one evidence source, not proof that the deployed component is affected.
- **Core Planner orchestrates, it does not duplicate scanners.** It identifies evidence gaps and requests additional imports or targeted runtime checks. Black-box and Hybrid workflows may orchestrate external DAST tools and APTT-native protocol-specific diagnostics without requiring a general-purpose in-house DAST engine.
- Small first-party parsers, format validators, configuration readers, and source-context extractors are allowed where they improve normalization or correlate evidence. They are supporting utilities, not a commitment to a general-purpose SAST product. The existing Python/Django source analyzer is retained as an optional, bounded context/enrichment helper; broadening it into whole-program or multi-language SAST is explicitly out of scope.
- White-box means that source, configuration, SBOM, identity, and scanner-produced internal evidence may be supplied. It does not mean APTT must scan source code itself. Missing scanner output or unsupported formats remain explicit coverage gaps, never evidence that a system is safe.

Acceptance requires tested import/normalization and provenance for representative SAST/SCA/DAST sources, including CycloneDX JSON and SPDX 2.2/2.3 component inventories; preservation of raw artifacts; component identity, version, PURL/CPE, license/hash and dependency-relationship normalization; CPE-based NVD CVE candidate correlation with conservative applicability; versioned PURL-based OSV advisory lookups with preserved aliases, affected-package ecosystem/name/PURL identity, explicit affected versions, structured range events, and conservative tri-state component-version applicability; distro-aware advisory/backport correlation for Debian, Alpine, and RPM-family packages; and Planner follow-up from missing evidence. Component inventory must remain distinct from vulnerability findings, and an SBOM component or CPE lookup hit alone must not establish CVE applicability. It does **not** require APTT to match the detection coverage of dedicated SAST/DAST/SCA products.

**Implemented Planner slice:** deterministic component evidence-gap recommendations consume normalized `ComponentResearch` and distinguish missing identity/version, NVD/OSV lookup states, advisory matches, unresolved CVE applicability, runtime mapping, and vendor backport evidence. Exact SBOM → OCI manifest → Docker image config → running-container component relationships are persisted with integrity-checked provenance; mapping packages to host processes, applications, and services, plus Attack Graph/attack-path integration, remain open. Component history is used to compare assessment observations, not to manage remediation.


## Plugin, Tool Adapter, and Protocol Extensibility

- Define versioned adapter interfaces and capability manifests for scanners, evidence sources, execution tools, protocol/domain workflows, authenticated collection, terminal/session providers, and optional C2 integrations.
- Distinguish import-only, analysis-only, recommendation/planning, execution-capable, and session-capable adapters. A tool being installed or named in the knowledge base does not imply every capability.
- Capability manifests declare supported domains/platforms, tool and adapter versions, input/output schemas, prerequisites, authentication needs, action categories, privilege requirements, evidence types, side effects, timeouts, supported options, and known limitations.
- Keep adapters isolated from Core business logic; use stable contracts, explicit dependency/version checks, bounded execution, structured errors, and raw artifact preservation.
- Provide an adapter registry, enable/disable/configure/diagnose/update lifecycle, compatibility checks, and clear UI/CLI/API visibility. Support third-party adapters only through explicit installation and trust review.
- Adapter failures, malformed output, incompatible versions, and missing dependencies must not corrupt project data or bypass scope checks. Adapters cannot grant themselves permissions or change engagement policy.
- C2/session adapters remain optional and separately permissioned; manual shell/session workflows and non-C2 authenticated connections remain supported.
- Acceptance: adapter contract tests, compatibility fixtures, sandboxed failure tests, capability declaration validation, and cross-client discovery/management tests.

## Backup, Restore, Recovery, and Data Migration

- Provide consistent project-level and full-workspace backup/restore, with documented inclusion/exclusion of raw artifacts, reports, configuration, adapter metadata, and encrypted secret references. Never silently export plaintext credentials or private keys.
- Backups must be integrity-checked, versioned, timestamped, and accompanied by a manifest containing schema/app version, project/engagement identifiers, artifact inventory, and checksums.
- Support restoring into an isolated location or preview mode before replacing active data. Show conflicts, missing adapters, incompatible versions, and secret re-link requirements before committing a restore.
- Provide database schema migrations with pre-migration backup, transactional/rollback strategy where supported, migration status, and clear recovery guidance. Never discard unknown fields or historical evidence silently.
- Define crash recovery for interrupted imports, tasks, terminal processes, session metadata, and report generation. Persist enough state to resume safely or mark work interrupted without falsely reporting completion.
- Define retention, archive, export, and deletion policies for projects and engagements; preserve immutable audit history according to configured retention requirements.
- Acceptance: round-trip project/workspace backup tests, corruption detection, interrupted restore/migration tests, compatibility tests across supported versions, and proof that scope/evidence/provenance/audit history survives restore.

## Security Architecture and Data Protection

- Define a threat model and trust boundaries for local GUI, CLI, API, Core, workers, adapters, tool subprocesses, terminals, remote sessions, storage, backups, and optional LLM providers.
- Centralize data integrity, project/engagement isolation and audit provenance in Core. Scope and action-category decisions are advisory metadata, not product authorization or permission gates. User authentication for accessing APTT data and secure credential handling remain separate platform security concerns.
- Store credentials, API tokens, SSH keys, session secrets, and provider credentials using OS-backed secure storage where available; otherwise use documented encryption-at-rest and key-management practices. Redact secrets from logs, task output, reports, exceptions, and exports by default.
- Use least privilege for workers and tool subprocesses, explicit working directories and environment allowlists, bounded resource/time/output limits, and isolation between concurrent tasks where feasible.
- Treat imported files, scanner output, PoC source, adapter metadata, API payloads, and LLM output as untrusted input. Validate schemas, constrain paths, avoid unsafe deserialization, and never execute imported/generated content implicitly.
- Protect session and terminal records: distinguish local process handles from remote access, restrict access to sensitive output, redact credentials/tokens, record operator actions, and define secure expiry/closure behavior.
- Maintain tamper-evident audit records for authentication, project/engagement changes, scope changes, approvals, policy decisions, tool invocations, PoC actions, session operations, exports, backup/restore, and administrative events. Keep critical audit evidence outside the assessed host during engagements.
- Define secure defaults for filesystem permissions, local API binding, CORS, authentication, dependency updates, signing/release provenance, vulnerability disclosure, and security incident recovery.
- Acceptance: threat-model review, secrets-redaction tests, project/engagement isolation tests, policy-bypass tests across all clients, subprocess-boundary tests, audit-tamper tests, and secure backup/restore tests.

### Native executable artifacts (EXE and ELF)

- APTT must ship **native, directly executable application artifacts** for both supported desktop platforms. Script launchers are not an acceptable final distribution format.
- **Windows:** provide a real PE32+ x64 executable (.exe) for the GUI and a real PE32+ x64 executable (.exe) for the CLI (or a single executable with explicit GUI/CLI subcommands if the UX remains clear). The executable must start without a .bat/.cmd wrapper, without requiring the user to install Python, and without invoking python.exe or a source entry-point script at runtime. A signed installer may install these executables and supporting resources.
- **Kali Linux:** deliver the GUI as a properly integrated desktop application, preferably through a DEB package with an application menu entry, icon, desktop metadata, bundled application runtime/resources as needed, and declared system dependencies. The GUI does not need to be published or presented as a separate user-facing ELF artifact. The CLI must be a directly executable x86-64 ELF binary, must not require a .sh wrapper or a separately installed Python interpreter, and must work from a terminal.
- Build the user-facing PE32+ EXE and ELF artifacts from the shared Python codebase using a maintained compilation/freezing toolchain selected by a documented technical evaluation (evaluate Nuitka first, with PyInstaller or another freezer as a fallback where its runtime model is acceptable). A PE/ELF file is the native executable artifact; it may contain a bundled Python runtime. The requirement is that users must not install or invoke a system Python interpreter, and must not need script wrappers. Do not describe a frozen executable as fully native machine-code compilation unless the chosen toolchain and build configuration actually provide that property. Prefer native builds on each target OS; do not treat cross-compilation as supported until verified in CI.
- The GUI and CLI may be separate executables or modes of a unified executable, but both must be native artifacts. The CLI must be independently invocable and usable headlessly; the GUI must launch as a desktop application.
- Bundle the Python runtime and required application dependencies where licensing and platform compatibility permit. Declare and validate external system libraries and pentest tools separately; do not attempt to bundle Kali's entire tool ecosystem into APTT.
- Preserve localization catalogs, Qt plugins/platform themes, icons, certificates where appropriate, migration resources, and other runtime data in the packaged layout. Verify that the application locates these resources from its installed location rather than relying on the source tree or current working directory.
- Generate and package platform-native application icon assets from the canonical APTT mark (Windows multi-resolution `.ico` and executable/file metadata; Linux `.png`/`.svg` icon, desktop-entry `Icon` field, menu/launcher integration, and package metadata). Ensure the same identity appears in taskbar/dock, window title/icon, installer, shortcuts, and About screen. The release archive must include all runtime assets, and clean-install CI must verify the installed shortcut/desktop entry resolves to the actual icon.
- Validate executable architecture and format in release CI: Windows GUI/CLI artifacts must be PE executables; the Kali CLI artifact must be ELF. For Kali GUI, validate the installed desktop application through its desktop entry/menu integration and launch it in a supported desktop session. Tests must exercise CLI commands and GUI startup in clean environments and verify that no separately installed Python interpreter or script wrapper is required.
- Provide reproducible build metadata, dependency/license manifests, artifact checksums, release signatures where available, and a documented update/rollback mechanism. Build failures or missing native artifacts block release.
- Developer mode may continue to support source execution and virtual environments, but this is explicitly separate from user-facing release artifacts and must not be presented as the production installation path.

### Cross-platform desktop technology and distribution

- **Primary implementation choice:** Python 3 for APTT Core and application services; **PySide6 (Qt 6)** for the integrated desktop GUI. Keep the GUI as a first-class desktop application, not a browser wrapper. Reuse the same Core services and persistent data model from GUI, CLI, and API.
- Use Qt Widgets for the information-dense desktop shell, navigation, tables, trees, dialogs, docking/resizable panels, and terminal workspaces. Use Qt-supported graphics/visualization components or a maintained graph library for attack-path views; select the graph implementation through a small UI adapter so it can be replaced without changing Core.
- Keep platform-specific code behind adapters: filesystem paths, process launch, terminal integration, secure credential storage, packaging, and optional system-tool discovery. Business logic, policy enforcement, data models, and workflow state remain platform-independent.
- Support **Windows x64** and **Kali Linux x64** as first-class desktop/CLI platforms. Kali is rolling-release and Debian-based; validate against current supported Kali images in CI/release qualification rather than hardcoding one Kali snapshot as permanently supported. Document minimum OS/runtime requirements and tested tool versions.
- Windows distribution: signed installer (EXE or MSI, final format selected during packaging work), installing standalone native PE32+ x64 GUI and CLI EXE artifacts, required runtime dependencies, upgrade/uninstall behavior, and preservation of user data.
- Kali distribution: Debian DEB package providing a desktop-integrated GUI application (menu entry, icon, application metadata, runtime/resources and declared dependencies) plus the standalone x86-64 ELF CLI. Evaluate AppImage as an optional portable GUI distribution; do not make it the only Linux installation method or bundle incompatible system libraries. A separate developer/source installation path may use a virtual environment.
- Provide both bundled desktop distributions and developer/source installation. CLI must also remain installable independently of the GUI. Installation must not overwrite system Python packages or require running APTT as root; privileged tool operations must be explicit and narrowly scoped.
- Detect platform capabilities and available external tools at runtime. Show missing tools, unsupported versions, permissions, and platform-specific limitations clearly; never imply that a tool is available merely because it is documented.
- Maintain platform-specific CI/release checks for Windows and Kali Linux: clean install, launch, CLI invocation, upgrade, uninstall/data preservation, path handling, subprocess/terminal behavior, localization loading, and representative workflow tests.
- PySide6/Qt licensing and third-party dependency licenses must be reviewed before distribution. Keep a dependency/license inventory and choose a distribution model compatible with APTT's selected project license; do not assume that packaging removes Qt licensing obligations.

### Localization policy and language rollout

- English is the sole documentation and product-interface language throughout product development, including the GUI, CLI, API human-readable messages, Knowledge Base, installer, and reports.
- Do not add Russian translations, Russian documentation, locale switching, or partial bilingual UI during the implementation phase. Keep identifiers, commands, schemas, API routes, and tool output stable and language-neutral as already defined by their technical contracts.
- Defer Russian localization and any additional interface languages until the product is functionally complete and the optional LLM integration (Milestone 8) has been implemented and accepted.
- After that gate, plan localization as a dedicated milestone covering GUI, CLI, API messages, reports, installer, and documentation together. English remains the canonical source language; translations must not alter machine-readable schemas or raw evidence.
- Acceptance for the current phase: user-facing source strings and maintained product documentation are consistently English. No incomplete Russian translation catalogs or mixed-language screens are shipped.
### APTT GUI product and visual design specification

The GUI is a first-class desktop application, not an administrative dashboard or a thin wrapper around CLI output. Its information architecture and visual language follow `docs/gui-design-spec.md`, which is the canonical detailed specification.

#### Visual language
- Use a dark graphite / charcoal foundation with several restrained gray surface levels. The main window is darkest, the sidebar is slightly lighter, and workspace panels/cards use distinct graphite shades.
- Do not use turquoise or blue as brand, decorative, or primary accent colors. Neutral gray controls, subtle borders, near-white primary text, and muted secondary text define the visual identity. Semantic status/severity colors are allowed only to communicate actual states and must be paired with text or icons.
- Avoid neon gradients, glow, glassmorphism, blur, decorative colored surfaces, oversized cards, and visual clutter.
- Buttons use moderate 7–9 px corner rounding; inputs, tabs, and compact cards use similarly restrained rounding. Do not mix square default Qt controls with custom widgets or use excessive pill-shaped controls.
- Use readable sans-serif typography for normal content and monospace typography for commands, IP addresses, hashes, IDs, and technical values. Keep primary content around 13–14 px and secondary content around 11–12 px, with a consistent hierarchy and sufficient contrast.
- All screens, dialogs, menus, tooltips, notifications, tables, trees, terminal views, and Knowledge Base views must use the same design system. Replace default QMessageBox and unstyled system controls with custom-styled equivalents.
- Provide consistent hover, pressed, checked, disabled, selected, and keyboard-focus states. Use one coherent icon family; no empty square placeholders or arbitrary symbols.
- Keep the interface information-dense but readable. Charts and attack graphs use the graphite palette, clear labels and legends, and explicit empty/loading/error states.

#### Application shell and workspaces
- Use a three-zone layout: collapsible left navigation, central workspace, and optional resizable right contextual inspector.
- The top bar shows the current Project and Engagement, Manual / Assisted / Automated mode, Core and Worker health, notifications, global search, and settings.
- Primary navigation includes Dashboard, Projects, Engagements, Assets, Reconnaissance, Vulnerability Research, PoC Engineering, Access & Sessions, Internal Recon, Privilege Escalation, Persistence, Post-Exploitation, Lateral Movement, Cleanup & Recovery, Findings, Tasks, Evidence, Attack Graph, Reports, Knowledge Base, Tool Manager, Terminal Manager, Session & C2 Integration Manager, and Settings.
- Dashboard provides engagement/task/finding/asset summaries, severity and task-state charts, activity history, coverage gaps, recent reports, and actionable Core recommendations. Summaries link to source records and never replace evidence.
- Projects and Engagements provide create/open/archive workflows, objectives, assessment profiles, optional technical Scope, lifecycle state, activity, coverage, assets, findings, and reports. Scope modes remain explicit; missing Scope does not silently change modes or block Planner.
- Reconnaissance and domain-specific workspaces cover Network, Web/API, Mobile, Linux, Windows, Wi-Fi, Bluetooth, Cloud, Containers/Kubernetes, Active Directory/Identity, Databases, Network Appliances, IoT/Firmware, and Source Code/Dependencies as capabilities become available.
- Findings and Vulnerability Research link assets, products/versions, CVE/CWE/CVSS/CPE, applicability, confidence, source provenance, validation state, evidence, related tasks, and analyst-facing defensive recommendations. APTT does not track implementation of those recommendations.
- PoC Engineering supports source discovery, diagnostic and full PoC workflows, operator-authored artifacts, editing, version comparison, static checks, execution, diagnosis, and PoC revision. Generated, sourced, and operator-authored PoCs use the same execution mechanism and configured Engagement rules; do not add origin-based restrictions. Validation attempts are evidence for the current assessment; reassessment after environmental changes is a new pentest activity.
- Access & Sessions, Internal Recon, Privilege Escalation, Persistence, Post-Exploitation, Lateral Movement, and Cleanup & Recovery expose separate lifecycle workspaces and distinguish hypotheses, attempts, confirmed transitions, and verified outcomes.
- Tasks shows evidence gaps, concrete commands, tool capability maturity, parameters, policy decisions, execution state, output, artifacts, and resulting recommendations. Core independently determines next steps and generates commands; this does not depend on the LLM.
- Evidence and Attack Graph preserve provenance, confidence, scope state, and whether relationships are hypothetical, attempted, or confirmed.
- Reports provide executive and technical views, methodology, coverage, findings, evidence, validation/PoC states, access transitions, attack paths, limitations, cleanup, and analyst-facing defensive recommendations.
- Knowledge Base is a first-class reading/research workspace with category navigation, search, readable Markdown, code blocks, source metadata, reliability, related articles, and Planner references.
- Tool Manager distinguishes catalog-only, command-guidance, import-only, and executable integrations; it must not imply a tool is installed or executable without detection and a working adapter.
- Terminal Manager and Session & C2 Integration Manager distinguish local processes, authenticated remote access, shell sessions, and C2-managed sessions. A local terminal must never imply that remote access exists.
- Settings covers appearance, runtime, storage, network, security, tools, Knowledge Base, optional LLM, notifications, and diagnostics. Local Autonomous Mode must manage Core, Worker, and PostgreSQL without requiring users to manually operate Docker/API/database services; Remote Server Mode uses the API.

#### Interaction, results, and acceptance
- Lists provide consistent sorting, filtering, column visibility, pagination/virtualization, and saved views where appropriate. Detail pages use predictable summaries, actions, related tabs, evidence/provenance, history, and contextual links.
- Forms provide inline validation, clear required/optional fields, safe defaults, and preservation of entered data after recoverable errors.
- Confirmations and policy messages must explain the actual technical action and its configured impact/scope decisions; do not introduce a legal-authorization attestation or an extra PoC-origin gate.
- Every page has designed loading, empty, partial, error, unsupported, and denied states. Notifications link to affected records; transient notifications are not the only record of important events.
- All GUI actions call shared Core services or versioned API contracts. GUI must not duplicate business logic, command generation, policy enforcement, or task state.
- Results clearly state what ran, against which target, what was observed, what is confirmed/hypothetical/unknown, which Evidence was created, what failed or remains incomplete, and what Core recommends next.
- Test keyboard navigation, theme consistency, all dialogs/menus/inputs, empty/error/loading states, large tables, long terminal output, narrow window sizes, restart/reconnect recovery, and supported scaling factors.
- Add visual regression tests that detect default/system-blue controls, unthemed dialogs, square controls, clipped text, low-contrast labels, and missing packaged fonts/icons/resources.
- The GUI is not complete while major lifecycle workspaces are missing, visually inconsistent, non-functional, or disconnected from persistent Core state. A technically working preview window is not a visual acceptance pass.
### Full assessment lifecycle
1. Engagement Setup — objectives, selected targets, optional technical Scope and exclusions, time window, credentials context, permitted action categories, profile selection, and engagement metadata.
2. External Reconnaissance — asset discovery, DNS, network, TLS, web/API, exposed services, and external attack-surface mapping.
3. Vulnerability Research — normalize evidence, identify products/versions, correlate CVEs and advisories, assess applicability, confidence, and coverage gaps.
4. PoC Engineering — discover and review existing PoCs; generate diagnostic PoCs; where technically feasible generate full exploit PoCs; document, validate, diagnose failures, and revise PoCs.
5. Initial Access — distinguish candidate vulnerabilities, diagnostic confirmation, exploit attempts, and actually established access contexts. A reverse/bind shell or other command channel is one possible outcome, not a mandatory success condition; establish it only from independently observed session evidence.
6. Internal Reconnaissance — collect and normalize scoped host, endpoint, identity, network, service, package, configuration, and trust evidence from confirmed access contexts or supplied artifacts.
7. Privilege Escalation Research — analyze local privilege boundaries, permissions, services, packages, kernel/build evidence, identities, and applicable vulnerabilities; track hypotheses and confirmed transitions separately.
8. Persistence Research — assess persistence exposure and defensive visibility using authorized benign/reversible validation; track test artifacts and cleanup state.
9. Post-Exploitation Research — assess scoped capabilities, exposed resources, security controls, identity and network relationships; distinguish accessible, inspected, and actually collected/transferred data.
10. Lateral Movement & Pivot Research — model evidence-backed potential paths and confirmed access transitions across in-scope assets.
11. Cleanup & Recovery — inventory assessment-created changes/artifacts, record cleanup attempts and verified restoration, and report residual assessment artifacts.
12. Reporting — produce evidence-linked technical findings, coverage limitations, timelines, PoC and validation states, access transitions, attack paths, cleanup status, and executive/technical exports.

12. Reporting — produce evidence-linked technical findings, coverage limitations, timelines, PoC and validation states, access transitions, attack paths, cleanup status, and executive/technical exports.

### Arbitrary lifecycle entry and partial assessment support

APTT must allow an operator to begin work at **any lifecycle phase or an individual workflow step**, rather than requiring the assessment to proceed chronologically from Engagement Setup or External Reconnaissance. The twelve phases describe connected capabilities and reporting structure; they are not a mandatory linear wizard or a prerequisite chain.

- Provide an explicit entry action for every lifecycle workspace and supported workflow step. Examples include starting directly with Vulnerability Research, PoC Engineering, Internal Reconnaissance, Privilege Escalation Research, Post-Exploitation Research, Cleanup & Recovery, or Reporting.
- Permit work to begin from a newly created or existing Engagement, an existing asset/finding/access context, or imported evidence such as scanner reports, inventories, logs, source-code results, configuration exports, screenshots, and manually supplied observations.
- Do not require earlier lifecycle phases to be marked complete, and do not automatically execute preceding phases merely because they appear earlier in the lifecycle.
- The selected entry point is explicit and persisted with the task/workflow context. Starting at a phase must not imply that earlier phases were completed, tested, or not applicable.
- The deterministic Core evaluates the actual prerequisites of the selected operation. If required information is missing, it identifies the exact missing inputs, asks the operator for them, or proposes focused evidence-collection tasks. It must not impose unrelated phase-completion requirements.
- The Planner may recommend work in earlier or later phases, or branch into parallel domain workflows, whenever new evidence creates a relevant gap. The lifecycle is iterative and evidence-driven, not a one-way state machine.
- Support resuming any phase, workflow step, task, and imported investigation context after application restart. Preserve task dependencies, evidence provenance, asset/Engagement association, progress, and prior results.
- Reporting is available at any time using the evidence currently available. Reports must clearly distinguish assessed coverage, unassessed areas, missing evidence, unsupported workflows, and inconclusive results; report generation must not wait for lifecycle completion.
- GUI and CLI expose equivalent entry-point selection, evidence import, prerequisite inspection, resume, and reporting semantics through the shared Core.
- Arbitrary entry does not bypass technical controls. Configured Scope, action/impact policy, approval rules, execution limits, and adapter capabilities continue to apply to each applicable operation. This is not a legal authorization gate and must not introduce one.

### PoC Engineering: generation, debugging, and repair
- Treat PoC research and generation as two complementary, first-class entry paths: **CVE-driven** (a specific catalogued vulnerability, product/build/version applicability, vendor advisories, CPE, patches/backports, exploit references) and **CWE-driven** (a weakness class supported by code/configuration/protocol/runtime evidence, including CWE-only findings with no applicable CVE). Neither path may be reduced to the other.
- For CVE-driven PoCs, retain the exact CVE identity, affected product/version/build, applicability rationale, vendor/advisory evidence, exploit conditions, and links to related CWE classifications only when supported.
- For CWE-driven PoCs, use the specific CWE definition and variant, affected component/technology, route/endpoint/protocol/code/configuration context, attacker-controlled inputs, trust boundary, authentication/authorization principal, preconditions, and observed evidence. A CWE identifier alone is not enough to invent a target-specific exploit; when context is missing, request evidence or generate a bounded diagnostic template that clearly marks unresolved assumptions.
- The **Unified PoC Generation & Execution Engine** must accept either a CVE context, a CWE context, or a finding that links both. It shares artifact/revision/provenance, usage-guide, static-review, execution, runtime-validation, repair, and evidence-lifecycle contracts while keeping CVE applicability reasoning separate from CWE weakness-class reasoning.
- Search configured public/vendor/research sources for existing PoCs; retain source provenance, revision/hash where available, stated prerequisites, affected versions/platforms, license/source trust notes, and validation status. A link or repository label is not a validated PoC.
- Evaluate a candidate against target evidence, product/version/build, architecture, configuration, dependencies, authentication context, and intended outcome. Record compatibility as confirmed, likely, incompatible, or unknown with rationale.
- Generate a **diagnostic PoC** when needed to test a specific vulnerability condition with minimal impact. A diagnostic result confirms only the tested condition and does not imply full exploitation or access.
- Offer **full Exploit PoC generation** as an independent PoC workflow whenever requested; a diagnostic PoC, diagnostic confirmation, CVE confirmation, CWE confirmation, provisional CVSS calculation, static review, or sandbox run is not a prerequisite for generation. Do not impose PoC-module-specific restrictions or extra confirmation gates on generation. Scope remains advisory metadata. Before executing a generated Exploit PoC, display a clear warning describing potential availability, integrity, confidentiality, and data-impact consequences and require the user's explicit acknowledgement; this is the single risk confirmation for that execution. Do not add a second approval or Scope gate.
- Generate a complete usage guide with purpose/mechanism, prerequisites, environment, dependencies and installation, parameters, execution sequence, expected output, interpretation, troubleshooting, limitations, and cleanup/recovery notes.
- Distinguish static review, syntax/dependency checks, controlled runtime validation, diagnostic confirmation, successful exploitation, and impact confirmation. Never label an unexecuted or unvalidated artifact as working.
- **PoC failure diagnosis:** accept the exact PoC revision, invocation parameters, environment/platform details, stdout/stderr, exit code, stack trace, target response, and relevant evidence. Classify likely failure causes such as wrong assumptions, version mismatch, missing dependency, invalid parameters, protocol/configuration mismatch, permissions, network conditions, or environmental constraints.
- **Evidence-driven repair:** identify missing facts first; when required, create a concrete evidence request or narrowly scoped follow-up task. Produce a new versioned PoC revision with a change summary and rationale; preserve the original artifact and all prior results.
- **PoC validation lifecycle:** track generated → statically reviewed → ready for analyst validation → attempted → validated / failed / inconclusive / incompatible / blocked by missing evidence. Keep PoC revision history and each validation attempt as assessment evidence. Do not model application patching or remediation verification as a product workflow.
- Prevent blind infinite rewrite loops. Bound retries by distinct evidence or meaningful hypotheses, detect repeated failures, and return a clear blocker/alternative research path when progress is not evidence-supported.
- Apply the same PoC lifecycle to initial-access and privilege-escalation research while explicitly identifying the intended transition and required privilege context.
- **Shell and session outcome modeling:** PoC specifications must declare whether the intended result is a diagnostic signal, one-shot command execution, a non-interactive command channel, or an interactive shell/session. Treat these as distinct outcomes with explicit prerequisites, expected evidence, limitations, and validation states. A successful command response must never be reported as an established interactive session.
- **Authorized shell-delivery research:** when technically relevant to a confirmed finding, assess whether the target and engagement conditions support a controlled reverse connection, bind connection, existing authenticated channel, agent-based session, or another documented access mechanism. Record required network direction, listener/callback endpoint, protocol, platform, privilege context, egress/reachability assumptions, and failure conditions. Do not assume reverse connectivity is possible merely because command execution works.
- Generated PoCs may include a documented, operator-reviewable shell/session integration path. Keep vulnerability verification, exploit execution, shell establishment, and session interaction as separate stages. Display Scope-match and impact metadata at each boundary, but do not block operator-selected runtime actions because of Scope or product-defined action permissions. Require only the single risk acknowledgement before executing an Exploit PoC. Provide a harmless diagnostic mode where feasible and preserve a non-shell fallback when interactive access is unsupported or unnecessary.
- **PoC-to-session handoff:** if a PoC reports a possible callback, APTT must wait for independently observed listener/session evidence before creating an Access Context. Correlate the callback with the engagement, exact target, PoC revision, task, time window, and operator; reject or quarantine unexpected callbacks rather than silently attaching them to an engagement.
- Generated PoC artifacts and guides must disclose network side effects, ports/protocols, callback/listener requirements, expected telemetry, cleanup obligations, and recovery steps. No generated PoC may silently launch a listener, establish persistence, or execute follow-on commands.

### Product-level acceptance criteria
- The project-first hierarchy is enforced: a project contains one or more engagements; each engagement owns its independent scope, approvals, task policy, and assessment history; targets/assets are linked records, not separate chat-only workspaces.
- GUI and CLI are released for Windows x64 and Kali Linux x64 from a shared platform-independent Core, with documented platform-specific capabilities and installation/upgrade behavior.
- Russian and English are complete first-release languages for GUI and CLI; machine-readable JSON/API contracts remain locale-independent and original tool evidence is preserved verbatim.
- A single engagement supports the complete authorized chain from external discovery through confirmed access, internal reconnaissance, privilege escalation, and horizontal movement, with every transition linked to evidence and Access Contexts.
- GUI contextual tabs and optional investigation threads are navigational/presentation features; project, engagement, scope, evidence, tasks, PoCs, sessions, and reports remain persistent Core records.
- CLI and API provide functional parity for every supported Core workflow, including non-interactive automation, structured output, durable tasks, sessions, reporting, and administrative recovery operations.
- Tool/plugin adapters use versioned contracts and cannot falsify audit provenance, bypass project/engagement data isolation, or suppress configured technical resource limits. Scope remains advisory and cannot be used as a product permission gate.
- Backup/restore, schema migration, interrupted-work recovery, secure credential handling, project isolation, and tamper-evident audit are release acceptance requirements.
- A clean installation exposes the APTT CLI and GUI entry points with consistent product/version metadata and one shared persistent workspace.
- APTT GUI follows the dark-first visual specification: restrained solid surfaces, no gradients/glass/glow/decorative effects, consistent design tokens, accessible contrast, and a complete dark theme across every screen.
- The GUI provides the defined navigation/workspaces for dashboard, projects/engagements, reconnaissance domains, findings, PoC engineering, tasks, terminals/sessions, attack paths, evidence/activity, tools, reports, ATT&CK knowledge, and settings; unfinished capabilities are never disguised as functional tabs.
- Core GUI workflows are persistent and connected to shared Core services; GUI and CLI observe the same engagement, scope, task, evidence, finding, PoC, session, and report state.
- GUI interaction tests cover navigation, scope/authorization, task lifecycle, evidence review, PoC lifecycle, report generation, accessibility, dark-theme consistency, and recovery after restart.
- A user can complete supported workflows from CLI without launching GUI, and the GUI can reopen and inspect the same engagement, tasks, artifacts, and reports.
- Importing evidence from multiple tools updates one normalized asset/evidence model and preserves raw source artifacts and provenance.
- Manual, Assisted, and Automated modes are selectable by engagement/workflow; unsupported integrations degrade to explicit manual evidence requests.
- Background tasks, terminals, task history, and reports remain recoverable after application or UI restart.
- PoC references, generated artifacts, revisions, failure diagnoses, revision rationale, and validation-attempt evidence are linked and auditable.
- End-to-end tests cover GUI/API/CLI service parity at the Core boundary, lifecycle state transitions, data migrations, and recovery after interrupted tasks.
- Project/engagement tests prove that horizontal movement and subsequent internal assessment remain in the originating engagement, while a separate engagement has independent scope, credentials context, approvals, and audit history.
- CLI and API expose every supported Core capability without GUI dependency; contract and parity tests prevent GUI-only workflows or client-specific state divergence.
- Adapter contracts, project/workspace backup and restore, migration recovery, secrets protection, session security, and tamper-evident audit are covered by automated tests.
- Packaging, CI, docs, examples, environment templates, and tests use APTT naming; any intentional legacy compatibility is explicit and tested.

## Implementation roadmap

APTT is developed first as a self-contained vulnerability research application. CLI, local storage, reports, and source research must remain useful without an LLM. HTTP/OpenAPI is an optional integration surface.

## Cross-cutting assessment model
APTT is intended for authorized black-box, gray-box, and white-box security assessments. These are engagement profiles over one shared evidence and asset model, not separate products or separate analysis engines.

- **Black-box:** analyze externally observable attack surface and evidence supplied by network, web, API, DNS, TLS, and other external assessment tools. Do not assume internal host, package, source-code, or identity visibility.
- **Gray-box:** correlate external observations with explicitly supplied credentials, limited authenticated results, partial inventories, architecture notes, and scoped internal access.
**Hybrid is a product-wide mixed-evidence assessment profile**, not a CWE-specific feature: it combines externally observable Black-box evidence with whatever internal/privileged White-box evidence is available, while retaining each source's provenance, confidence, and contradictions. Black-box, Gray-box, White-box, and Hybrid describe evidence availability; they do not imply permissions or execution impact.

- **White-box:** additionally consume source-code and configuration findings (primarily from integrated specialist scanners), dependency and SBOM data, endpoint inventories, cloud/container configuration, identity-system exports, and other internal artifacts. White-box is an evidence-availability profile, not a requirement for an APTT-owned SAST engine.
- A single engagement may combine profiles by target or asset. The selected profile controls expected evidence, coverage gaps, and recommendation eligibility; it must never be used to infer that inaccessible evidence is absent.
- All recommendations must be tied to an explicitly authorized engagement scope, a concrete asset/evidence gap, a tool capability, expected output, and a risk category. APTT proposes commands and workflows; it does not silently execute scanners, exploit code, or model-generated commands.
- Tool support has two distinct dimensions: importing and normalizing tool output, and planning a useful next assessment step with that tool. An import adapter does not imply a follow-up planner exists, and a planner must verify tool availability/version/options before presenting a command.
- Evidence provenance, timestamps, coverage limitations, authentication context, and collection method must survive normalization and report comparison.



## Engagement entry points, discovery, and asset classification

An engagement may start with only an IP address or domain, or with a non-network artifact. APTT must not require advance knowledge of the target OS, technology stack, or pentest domain. Entry-point type, assessment profile (black-box/gray-box/white-box), and domain workflow are separate concepts.

- Supported entry points: IP/CIDR/hostname/domain/URL; web/API URL and OpenAPI/GraphQL schema; Android APK/iOS IPA and package/bundle identifiers; authorized Wi-Fi surveys/captures/interfaces; Bluetooth/BLE device observations and service inventories; Linux/Windows endpoints and authenticated inventory; cloud provider/account/project/subscription/tenant; Docker image/registry/host and Kubernetes cluster/context/manifests; source repository/source archive/SBOM/dependency manifests/SAST-SCA-secrets-IaC output; IoT/firmware image/device evidence; router/switch/firewall/VPN/controller configuration; database endpoint/schema/configuration; and manual documents, screenshots, logs, scan outputs, or unknown/mixed evidence.
- Multiple entry points may coexist in one engagement and correlate into one asset/evidence/attack-path graph. A single IP/domain does not imply that all other domains exist or are authorized.
- Add an **Assessment Discovery Engine** to choose discovery based on actual entry-point type, including minimal black-box starts with only an IP or domain. Wireless, Bluetooth, mobile, cloud, source, firmware, and endpoint entry points use their own evidence sources rather than being forced through IP/domain reconnaissance.
- Add an **Asset Classification Engine** that classifies assets, services, technologies, platform hints, and likely domains with confidence, provenance, source, timestamp, and contradictory evidence.
- Add an **Attack Surface Mapper** and **Domain Workflow Registry**. One asset may have multiple applicable workflows (for example web + Linux + database + container); workflow selection depends on evidence, scope, prerequisites, and tool capability.
- Add a **Coverage Manager** and iterative planner loop: collect → normalize → classify → identify gaps → plan → collect → update. Discovery is not a one-time scan.
- Keep unknown, not observed, not tested, not applicable, unsupported, out of scope, inconclusive, and confirmed as distinct states. Unknown must never be treated as absent or safe.
- Discovered DNS names, redirects, certificate relationships, hosting relationships, and network paths do not automatically authorize testing newly discovered or third-party assets.

## Scope and execution policy

Scope is optional, first-class Core assessment context and audit metadata. It is not a legal authorization mechanism, consent form, or product permission gate. Users remain independently responsible for ensuring they have the legal right to assess selected systems; APTT does not collect or confirm that authorization. APTT never refuses, blocks, cancels, or requires additional approval solely because a target is outside configured Scope or no Scope policy is configured.

### Scope configuration
- Provide a dedicated **Scope** setup step where the operator chooses Scoped or Unscoped mode and, when Scoped, configures the technical target allowlist. Show a readable preflight summary, but do not require legal authorization confirmation.
- Support inclusions and exclusions for IPv4/IPv6 addresses, CIDR ranges, hostnames, domains/subdomains, URLs/path prefixes, ports/protocols, applications/packages, cloud accounts/projects/subscriptions/tenants, Kubernetes contexts/clusters, wireless networks, Bluetooth devices, endpoints, repositories, firmware artifacts, databases, and network appliances.
- Configure permitted action categories independently: passive collection, low-impact discovery, active scanning, authenticated checks, diagnostic validation, exploit execution, post-access research, persistence validation, lateral-movement validation, and cleanup. A broad assessment profile or broad target scope must not implicitly permit every action.
- Support time windows and blackout periods, request/packet budgets where applicable, rate/concurrency limits, permitted source systems, credential-use constraints, emergency stop conditions, and per-target overrides. Overrides may narrow parent policy; they must not silently broaden it.
- Record technical Scope policy changes with actor label, timestamp, reason, validity period, and immutable policy version. Do not collect authorization references, authorizing-party attestations, or legal confirmation timestamps.

### Scope modes
- **Scoped:** the configured target list is used to calculate and display advisory match/mismatch metadata. Exclusions are visible in previews and reports but do not prevent an operator-selected action.
- **Unscoped Assessment:** explicit opt-in mode in which no Scope target allowlist is configured or enforced. The operator can assess targets discovered during the engagement without adding each one to a Scope list. This mode is a first-class persisted Engagement setting, not an inference from a missing policy. It does not trigger a legal authorization confirmation.
- Selecting Unscoped is explicit, visible, and auditable. Existing engagements and newly created engagements default to Scoped unless the operator deliberately selects Unscoped. Switching modes records the actor label, timestamp, reason, and previous/new mode; it does not ask the operator to attest to legal authorization.
- In both Scoped and Unscoped modes, missing policy data or a target mismatch is shown explicitly and recorded where possible; it never blocks planning, target discovery, Task handoff, or operator-selected execution. Scoped and Unscoped remain distinct saved settings and are never silently rewritten.
- Unscoped means no target allowlist is configured. Scoped means an allowlist is configured and can be evaluated for operator awareness. Neither mode is proof of legal authorization; neither mode imposes a product permission gate. User-selected tool parameters, resource limits, audit and cancellation remain available.
- The explicit mode must be visible in GUI/CLI task previews, queue entries, audit history, and reports. It is not inherited silently by a different engagement.
- Show the current scope mode and effective policy in every task/command preview. Provide a prominent stop-all-active-tasks control.

### Scope Manager and Audit Context

**Implemented foundation — advisory by design:** A deterministic Scope evaluator, append-only PostgreSQL policy versions and decision history, and CLI/API policy/evaluation workflows are available. The evaluator records match/mismatch, rule, policy version, target, action and reason for operator visibility. Scope decisions never act as product permission gates.
- Expand the central **Scope Manager** for optional target metadata, matching, versioning and immutable change history. Support IP/CIDR, hostname/domain, URL/path, port/protocol and domain-specific identities where useful.
- Resolve and display DNS addresses, redirects, aliases and target relationships as evidence/provenance. Resolution changes must be visible in Task artifacts and reports, not used to silently broaden or deny operator-selected work.
- Do not block out-of-scope, ambiguous, shared or third-party targets. Display the exact mismatch/ambiguity and let the operator choose whether and how to proceed.
- Scope changes create immutable audit events with actor label, timestamp, old/new metadata and reason. Existing or pending Tasks are not automatically blocked or cancelled solely because Scope metadata changes.
- Scope decisions (match/mismatch, matched rule, policy version, resolved target, action category, reason) appear in Task history and reports. LLMs and generated PoCs cannot falsify or erase this provenance.

### Campaign-wide Stealth Strategy

Stealth Strategy is a first-class Engagement setting that shapes planning, evidence collection posture, and visibility objectives across the complete assessment lifecycle. It is not merely a detection-validation switch and remains independent from Operating Mode, Scope Mode, Assessment Profile, and Execution-Impact Profile.

- Provide independent visibility profiles: **Standard**, **Low-observability**, and **Controlled detection validation**.
- Provide execution approaches: **Controlled validation**, **Simulation**, and **Analysis**. Controlled validation uses the normal Task lifecycle and operator-selected target/tool parameters. Simulation uses harmless test artifacts or a lab harness. Analysis does not execute target actions.
- Persist campaign parameters for request rate, concurrency, collection depth, retry budget, scheduling windows, defender-notification context, expected telemetry, detection objectives, stop conditions, recovery plan, and operator pause preferences. Each adapter must report which parameters it enforces, treats as advisory, or does not support.
- Apply phase-specific strategy context to campaign planning, reconnaissance, enumeration, vulnerability assessment and research, exploit research and PoC engineering, initial-access assessment, internal reconnaissance, privilege-escalation assessment, persistence assessment, lateral-movement assessment, post-exploitation research, cleanup/recovery, and reporting.
- Allow a campaign to start at any supported lifecycle phase. Stealth Strategy must not force a linear sequence, require a restart at reconnaissance, or make an integrated tool unavailable solely because of its nominal phase.
- Preserve the strategy in immutable operation plans and task-time snapshots. Later Engagement changes must not silently rewrite the strategy under which an already queued or running task was planned.
- Low-observability means bounded operational impact and deliberate collection choices, not invisibility or guaranteed avoidance of security monitoring. It must not be used to conceal unauthorized activity or defeat monitoring.
- Controlled detection validation records its objective, target, approved test window, expected telemetry, success criteria, stop conditions, and recovery evidence. Results distinguish observed, not observed within tested coverage, inconclusive, and unavailable telemetry.
- APTT may explain visibility implications, evidence provenance, and defensive detection opportunities. Cleanup/recovery tracks assessment-created artifacts and restoration; it does not silently alter or remove security telemetry or audit records.
- Preserve complete operator-visible, tamper-evident APTT audit records outside the assessed host. Stealth Strategy does not silently change native tool flags or override operator-selected target/argv. It remains separate from configured rate, timeout and other real execution parameters. Legal permission remains the operator's responsibility; APTT does not collect a legal authorization attestation.

Implementation sequence:
- [ ] Complete versioned Stealth Strategy updates for existing Engagements, including immutable change history and optimistic concurrency.
- [ ] Preserve strategy context through plan persistence, task handoff, task snapshots, retries, and campaign resumption.
- [ ] Extend the common Tool Integration contract with typed strategy context and adapter capability reporting.
- [ ] Apply supported rate, concurrency, collection-depth, retry, and scheduling parameters in adapters; explicitly report unsupported/advisory settings.
- [ ] Add end-to-end tests across Operating Modes, Scope Modes, Assessment Profiles, Execution-Impact Profiles, arbitrary lifecycle entry points, and task resumption.
- [ ] Complete controlled detection-validation result correlation with expected telemetry and coverage-qualified outcomes.


## End-to-end assessment lifecycle and attack-path research

APTT is intended to coordinate an iterative, evidence-driven assessment from initial scope definition through external discovery, vulnerability research, initial access, internal reconnaissance, privilege analysis, persistence assessment, post-exploitation research, lateral-movement research, cleanup, and reporting. These are connected research stages over one engagement and shared asset/evidence model, not isolated tools or an assumption that every stage is applicable to every target.

- **Initial access and privilege escalation are distinct access transitions.** A vulnerable service, a successful diagnostic check, an exploit attempt, and an actually obtained interactive/non-interactive access context are separate facts. APTT must never infer that an account was created, a session exists, or elevated privileges were obtained unless evidence confirms it.
- **Access Context:** record the affected asset, principal/account, access mechanism, authentication context, observed privilege level, confirmed capabilities, collection time, provenance, and unknowns. Support multiple simultaneous contexts per asset and engagement, and preserve their history as access changes.
- **Command channels, shells, and C2:** model reverse shells, bind shells, authenticated remote shells, agent-based sessions, and other authorized command channels as distinct access mechanisms with explicit transport and capability metadata. C2 is an optional, separately controlled integration layer—not a prerequisite for APTT Core and not synonymous with every shell. Support documented adapters to compatible, operator-controlled C2/session platforms where available, while retaining manual and non-C2 session workflows.
- A session record must capture its originating engagement/target, callback or connection direction, listener/controller identity, transport/protocol, timestamps, principal, privilege level, host/platform, session state, confirmed capabilities, originating task/PoC revision, and provenance. Distinguish listener started, callback observed, session authenticated/established, command channel responsive, and session closed/expired; none implies the next.
- The planner may recommend a shell or C2/session path only when the current Access Context, target evidence, network reachability, egress constraints, platform, scope, permitted action category, and engagement approvals support it. If prerequisites are unknown, create focused evidence-gathering tasks instead of guessing.
- C2/session operations expose target, listener, callback, session lifetime, Task linkage, audit provenance and cleanup/recovery controls. Scope/action metadata remains advisory; the operator selects targets and actions and is responsible for legality and consequences. Do not add product permission gates or extra approval steps.
- **Persistence Research:** assess whether persistence mechanisms or weaknesses are present and whether authorized, benign, reversible validation can demonstrate detection and response. Track observed mechanism, required privilege, evidence, telemetry/detection outcome, test artifact, cleanup status, and residual uncertainty. Do not equate a persistence hypothesis with established persistence.
- **Post-Exploitation Research:** organize scoped, evidence-based assessment of the capabilities and exposure available from a confirmed access context: host configuration, identity and privilege boundaries, services, applications, permitted data exposure, network relationships, and security-control visibility. Record what was inspected and its coverage; do not infer that accessible data was collected or transferred.
- **Lateral Movement and pivot research:** model relationships and potential paths between assets using evidence about network reachability, trust, identity, and permissions. A possible path is not a confirmed transition; each transition requires its own evidence and access context.
- **Cleanup and recovery:** maintain an inventory of assessment-created artifacts and changes, record cleanup attempts and outcomes, and identify residual artifacts requiring analyst attention. Preserve evidence and audit history; cleanup concerns only artifacts introduced by the assessment.
- The planner must treat persistence, post-exploitation, lateral movement, and cleanup as profile- and scope-aware domains. It should provide manual evidence requests when a reliable adapter or validated workflow is unavailable.
- The PoC model must be context-aware: initial-access and privilege-escalation findings use the same discovery, applicability, provenance, validation, diagnostic-PoC, and exploit-PoC lifecycle, while clearly identifying the intended outcome and required preconditions. A privilege-escalation candidate must not be presented as a successful elevation until confirmed.
- APTT remains useful without remote agents or a permanent listener. Evidence can arrive through tool adapters, explicit imports, manual analyst input, or optional authenticated collection integrations. Any execution/collection integration is separate from deterministic analysis and records engagement Scope context without treating it as a product permission gate.

## Tool ecosystem map (planned coverage; not a claim of current implementation)
The following are candidate tool families to guide adapter and planner development. A tool is not considered supported merely because it is named here: support requires a documented adapter or validated recommendation template, fixtures, version/option checks, and clear safety/scope metadata.

- **External attack-surface discovery (black-box):** Amass, Subfinder, Assetfinder, dnsx, httpx, Naabu, Nmap, Masscan; DNS and certificate-transparency evidence.
- **Web and API assessment (black-box / gray-box / white-box):** Burp Suite, OWASP ZAP, Nuclei, Nikto, WhatWeb, ffuf, feroxbuster, testssl.sh; API schema and traffic imports for REST, GraphQL, and SOAP.
- **Network protocols and infrastructure (black-box / gray-box):** Nmap/NSE, Netcat, testssl.sh, enum4linux-ng, SNMP and DNS assessment utilities; network-device and firewall configuration evidence for white-box work.
- **Active Directory and identity (gray-box / white-box):** BloodHound/SharpHound, NetExec, Impacket, LDAP enumeration and directory-policy exports. Recommendations must distinguish unauthenticated observations from authenticated collection and privileged actions.
- **Linux and Windows endpoints (gray-box / white-box):** Lynis, OpenSCAP, osquery, Windows security-policy and system inventory exports, plus package-manager inventories and configuration-audit results.
- **Wireless (black-box / gray-box):** Kismet and Aircrack-ng ecosystem results, wireless survey exports, access-point configuration and authorized client-side assessment evidence.
- **Mobile (gray-box / white-box):** MobSF, JADX, apktool, Frida and platform-native diagnostic/security reports; distinguish static artifacts from runtime observations.
- **Cloud and infrastructure-as-code (gray-box / white-box):** Prowler, ScoutSuite, cloud-provider security posture exports, Terraform/IaC scanners and IAM/configuration evidence.
- **Containers and Kubernetes (gray-box / white-box):** Trivy, Grype, kube-bench, kube-hunter and Kubernetes configuration/RBAC exports; distinguish image findings from live-cluster findings.
- **Source code, secrets and dependencies (white-box):** Semgrep, Bandit, Gitleaks, OSV-Scanner, Dependency-Check, SBOM formats and repository-native security findings.
- **Databases, IoT and firmware (all profiles as applicable):** database-native audit exports and protocol-specific assessment tools; Binwalk and firmware/static-analysis reports; device inventory and configuration evidence.
- **Bluetooth and BLE:** BlueZ utilities, bluetoothctl, btmon, Wireshark/tshark and BLE inventory/analysis tools; distinguish passive discovery, pairing/security review, and active interaction with devices.
- **Password and authentication auditing:** Hashcat, John the Ripper and Hydra as candidate integrations for explicitly authorized password-audit workflows; support offline hash-audit inputs separately from online authentication testing, with rate/lockout constraints and credential-handling controls.
- **Packet capture, network monitoring and detection validation:** Wireshark, tshark, tcpdump, Zeek and Suricata; ingest PCAP/PCAPNG and structured alert/log exports, preserving capture provenance and time ranges.
- **Vulnerability research and exploit validation:** SearchSploit/Exploit-DB, Metasploit Framework, vendor advisories, NVD and OSV; keep vulnerability identification, applicability research, diagnostic validation, and full Exploit PoC generation/execution as distinct lifecycle capabilities.
- **Linux/Windows privilege and configuration assessment:** LinPEAS, WinPEAS, Seatbelt, Linux Exploit Suggester, Lynis, OpenSCAP and osquery as candidate evidence sources; imported/manual results must retain execution context and privilege level.
- **Network interception and protocol assessment:** bettercap and protocol-specific DNS, DHCP, ARP/NDP, LLMNR/NBT-NS and proxy-analysis utilities; map each capability to the separately authorized passive, simulation, or controlled-active action category.

The planner must not assume every candidate tool is installed, licensed, reachable, or suitable for every engagement. It should expose prerequisites and offer a manual evidence request when no validated automated workflow exists. Missing evidence is not a negative finding.

### Tool coverage and adapter delivery expectations

- Maintain a broad, versioned catalog across all assessment domains; the catalog is not limited to the initial built-in tools.
- Deliver integrations incrementally by domain and capability. For each tool, record whether APTT supports discovery, import, normalization, planning/command guidance, managed execution, or interactive session handling. These are separate capabilities.
- Prioritize stable machine-readable interfaces and structured output formats. Where a tool has no stable API or output format, use a version-tested CLI adapter or manual import rather than brittle screen scraping.
- Prefer native package-manager installation or user-managed installations; APTT detects binaries and versions but must not silently install tools, modify system repositories, or run privileged installers.
- Keep optional/commercial tools optional. APTT must provide useful alternatives where possible and must not require paid licenses for its core workflows.
- Do not bundle the entire Kali tool collection into APTT containers or desktop packages. Container images should include only explicitly supported, redistributable dependencies; external tools can be installed in dedicated, documented tool images or discovered on the host.
- Each adapter requires contract tests, sanitized input/output fixtures, supported-version declarations, timeout/output/resource limits, failure isolation, and fuzz/property tests for its parsers.
- A tool may be listed as a candidate before integration, but UI/CLI must clearly label it as planned, import-only, command-guidance, or execution-capable. Never show a planned integration as installed or ready.

## APTT operating model and orchestration architecture

APTT is the central workspace and coordinator for an authorized assessment. External tools remain specialized executors and evidence sources; APTT owns project state, evidence normalization, correlation, task orchestration, follow-up planning, and reporting. Core analysis and planning must work without an LLM.

### Operating modes
- **Manual mode:** the analyst runs tools independently and imports files, pastes output, or submits evidence through the CLI/API/UI. APTT parses, correlates, tracks coverage, and recommends next steps.
- **Assisted mode:** APTT checks tool availability and version, prepares narrowly scoped commands/tasks, and presents them for analyst execution either in a APTT-managed terminal or an external terminal. Results are returned to the originating task and engagement.
- **Automated mode:** APTT can schedule and run supported tool integrations and collection workflows, collect outputs, normalize evidence, and enqueue subsequent eligible research tasks within the engagement's configured scope and permitted action categories.
- Modes may be selected per engagement or workflow and mixed within one engagement. Unsupported tools/workflows fall back to manual evidence requests rather than blocking the assessment.

### Tool integration and evidence flow
- **Tool Integration Layer:** provide a common adapter contract for tool discovery, availability/version/capability checks, input preparation, invocation where supported, output collection, exit status, errors, and raw artifact retention. Keep import/normalization support distinct from execution support and follow-up planning support.
- **Evidence Ingestion & Normalization:** accept structured reports, JSON/XML/text, stdin/API submissions, manual observations, and supported live tool output. Normalize into shared assets, services, identities, findings, observations, and evidence while retaining original artifacts, source tool/version, invocation parameters, timestamps, collection method, authentication context, and coverage limitations.
- **Nmap workflow:** support XML as the preferred structured interchange format, alongside normal and grepable output. Support manual import, watched-directory ingestion, and launching an installed Nmap from APTT where supported. On new results, update assets/services, compare with prior observations, run correlation, and enqueue relevant follow-up analysis.
- **Watched directories and event-driven ingestion:** optionally monitor configured result directories and import new/changed supported artifacts with duplicate detection and clear import status. This is a convenience path, not a required dependency.
- **Tool capability registry:** describe each supported tool's domains, supported versions/options, input/output formats, authentication requirements, prerequisites, evidence produced, execution/import/planning capabilities, and action category. Never infer support from a tool's name alone.
- **Remote collection:** support optional authenticated outbound collection integrations and optional remote result-submission/collector adapters where appropriate. APTT must not require a permanent network listener, reverse connection, or resident agent for ordinary operation; manual import and local tool execution remain valid paths.

### Runtime orchestration
- **Task Manager / scheduler:** persist tasks, dependencies, priority, queue state, start/end times, execution status, exit information, produced artifacts, retryability, and links to the engagement, asset, evidence gap, and originating recommendation.
- **Task lifecycle foundation:** persist idempotent task identities, engagement/mode/impact snapshots, target/action/tool, queue-time Scope decision lineage, bounded attempts, input/result/error state, and append-only lifecycle events. Manual tasks wait for explicit operator start; Assisted tasks wait for operator approval; Automated tasks enter the queue only when independent policy and approval requirements allow. Every worker dispatch revalidates the engagement snapshot and current Scope/impact policy immediately before the task enters Running.
- **Task Manager completion requirements:** implement durable queue claiming/leases, worker heartbeats, process supervision, cooperative cancellation and kill escalation, restart recovery for stale Running/CancellationRequested tasks, bounded retry/backoff, task dependencies and priorities, artifact retention with hashes/provenance, causal evidence/recommendation links, and event-driven planner reevaluation. A persisted task must never be treated as proof that its tool actually executed or that expected evidence was produced.

- **Background Worker:** execute eligible long-running imports, scans, enrichment, analysis, and report jobs outside the interactive UI request path. Persist task state so the UI/CLI can reconnect and show progress after restart. Worker availability must not be required for manual analysis or basic CLI use.
- **Terminal Manager:** provide managed local terminal processes for supported tools, capture stdout/stderr/exit status, associate output with the launched task, and expose interactive terminal sessions where technically supported. Keep remote host sessions/connections separate from local tool terminals and from the evidence/access-context model.
- **Session and connection management:** represent authenticated connections to assessed hosts as explicit, optional integrations. Track target, protocol, principal/context, connection state, and associated evidence without assuming that a local terminal is itself a remote access session.
- **Event/feedback loop:** every imported or collected result can trigger deterministic parsing, asset/evidence updates, deduplication, coverage recalculation, vulnerability correlation, attack-graph refresh, and planner reevaluation. Tasks must retain causal links to the evidence and recommendation that created them; prevent endless duplicate task generation.

### Analyst workspace
- **Unified engagement workspace:** provide a coherent view of scope, assets/topology, scans and imported artifacts, findings/CVEs, PoC references and artifacts, tasks/queue, access contexts, persistence and post-exploitation assessments, attack paths, timeline, and reports.
- **Task and recommendation lifecycle:** show suggested, queued, running, awaiting analyst input, completed, failed, inconclusive, cancelled, and out-of-scope states as applicable. Preserve task history and allow the analyst to inspect why a task was proposed and what evidence resulted.
- **Cross-tool workflow:** a recommendation may involve one or more tools or a manual analyst task. The planner should select based on the evidence gap, tool capabilities, engagement profile, scope, prerequisites, and expected evidence—not simply invoke every available scanner.
- **Resilience:** tool absence, process failure, malformed output, worker restart, API/UI disconnection, and partial imports must not destroy existing evidence or project state. Report partial completion and preserve diagnostic details.

## Roadmap audit clarifications and completion governance

This section resolves cross-section ambiguities found during the roadmap audit. It is normative and takes precedence over older shorthand wording elsewhere in this document.

### Dependency-aware implementation order

The agreed strategic order remains **Milestone 7 → remaining Milestones 0–6 → standalone platform completion (including the full native GUI migration and autonomous desktop delivery) → Milestone 8**. This is a delivery priority, not permission to implement Milestone 7 against missing or unsafe foundations.

**GUI sequencing is explicit:** do not modify GUI code, add GUI features, migrate screens to Tauri, or build/publish GUI artifacts until the standalone APTT product and its required Core milestones are complete. First finish and validate deterministic Core workflows, persistent data contracts, advisory Scope provenance, CLI/headless parity, integration tests and recovery behavior. Only then resume the planned Tauri 2 + React + TypeScript GUI work and autonomous desktop packaging. The GUI is a later product deliverable and must not pull engineering effort away from unfinished standalone APTT capabilities.

- Before expanding a Milestone 7 workflow, identify its concrete prerequisites in the dependency register: persistent engagement/target context, evidence and provenance model, deterministic policy decision interface, recommendation/task lifecycle, adapter capability metadata, and test fixtures.
- If a prerequisite is missing, implement the smallest reusable Core foundation required by the active Milestone 7 slice. Record that work as a prerequisite slice linked to the corresponding unchecked item in its owning milestone; do not build a parallel temporary implementation.
- Milestone 7 completion is limited to the currently scoped Guided Follow-up Reconnaissance capability and its explicitly listed acceptance criteria. It does not imply that every future domain workflow, GUI page, adapter, session/C2 integration, or lifecycle feature is complete.
- Do not mark a milestone item complete because an interface, placeholder, schema stub, or untested happy path exists. Completion requires implementation, automated tests, documentation where user-facing, and integration evidence.
- After Milestone 7, complete remaining Milestones 0–6 in dependency order. A prerequisite discovered during implementation may be pulled forward only to unblock a dependent item; this does not change the strategic order or justify unrelated scope expansion.
- Milestone 8 remains last and optional. No Core capability may require an LLM.

### Core component dependency register

Use this dependency order when decomposing milestones into issues and pull requests:

1. **Domain contracts and identity:** stable IDs, project/engagement ownership, target/asset identity, explicit entry-point/profile/workflow distinctions, schema versioning.
2. **Policy boundary:** technical Scope inclusions/exclusions, action/impact permissions, operational task-state transitions, policy versioning, deterministic policy decisions, execution-time revalidation and emergency stop. Legal authorization is not an in-app policy or attestation.
3. **Evidence foundation:** raw artifact storage, normalized evidence schema, provenance, timestamps, collection/authentication context, confidence, coverage and unknown-state semantics.
4. **Tool capability and adapter contracts:** capability manifests, version/prerequisite checks, import vs analysis vs planning vs execution vs session capability separation, bounded invocation and failure isolation.
5. **Research/correlation services:** product identity, applicability, finding lifecycle, deduplication, attack-surface and attack-path graph.
6. **Planner and task orchestration:** evidence-gap rules, deterministic recommendation generation, deduplication, task dependencies/status, approval handoff, execution results and feedback loop.
7. **PoC lifecycle:** source review, artifact/revision model, diagnostic/full-exploit distinction, static/runtime validation, failure diagnosis, PoC revision and validation-attempt provenance.
8. **Access and post-access lifecycle:** Access Context, session state, privilege transitions, persistence/post-exploitation/lateral research, cleanup and recovery.
9. **Client and distribution surfaces:** CLI/API parity, GUI workflows, localization, packaging, backup/restore, release qualification.
10. **Optional LLM client:** only after the standalone product and deterministic workflows are stable.

These are dependency relationships, not a replacement milestone numbering. Shared contracts must be implemented once in Core and reused by every client and adapter.

### Definition of done for every roadmap item

An item may be checked complete only when all applicable conditions are met:

- The behavior is implemented in the intended layer and uses the shared Core contract; no duplicate client-only business logic.
- Inputs, outputs, state transitions, error states, permissions, and ownership boundaries are documented or expressed in stable contracts.
- Positive, negative, boundary, malformed-input, unavailable-dependency, and policy-denied cases have automated tests as applicable.
- Persistent state survives application/worker restart where the item is stateful; migrations and backward compatibility are tested where schemas change.
- Evidence provenance, audit linkage, and raw-source preservation are tested where evidence or execution is involved.
- CLI/API/GUI parity is tested for the capability when those clients expose it.
- User-facing documentation, help, localization entries, and examples are updated where applicable.
- The relevant CI checks have completed successfully. A commit existing or a workflow not yet reported is not evidence of passing CI.
- The implementation has been reviewed against the relevant quality gates and does not leave misleading placeholders.

### Native executable and distribution acceptance matrix

The release artifact requirement means directly executable platform-native file formats, not necessarily that every byte of the Python application is ahead-of-time compiled machine code.

- Windows GUI and CLI deliver PE32+ x64 EXE files. Kali delivers a desktop-integrated GUI application through a DEB package and a directly executable x86-64 ELF CLI. The Kali GUI is not required to be exposed as a separate ELF download/artifact; ELF is a file format, not a required .elf filename extension.
- No user-facing release may require BAT, CMD, or SH launchers, a separately installed Python interpreter, a source checkout, or a manually activated virtual environment to launch the installed application.
- Bundling an application runtime is allowed and expected where needed. A bundled runtime is distinct from requiring the user to install Python. The selected build system's actual runtime model must be documented accurately.
- Evaluate at minimum: executable format/architecture, startup time, cold-start and memory use, package size, Qt plugin/resource discovery, native library compatibility, subprocess/terminal behavior, antivirus/SmartScreen implications where relevant, crash diagnostics, reproducibility, signing, update/rollback, and licensing.
- Prefer Nuitka as the first candidate for evaluation; compare with PyInstaller or other maintained alternatives using a small GUI+CLI proof of concept on each target OS. Select based on measured release criteria, not the assumption that a tool name guarantees native compilation.
- Build on native Windows and Kali runners/clean build images. Cross-compilation is unsupported until separately demonstrated and tested.
- Release CI must inspect PE headers for Windows GUI/CLI and ELF headers for the Kali CLI; install the Kali DEB and validate its desktop entry, icon, Qt resources/plugins, and GUI launch in a supported desktop environment. Launch packaged CLI artifacts in clean environments without system Python and exercise representative Core workflows.
- Installer/package tests must cover fresh install, upgrade, rollback or documented recovery, uninstall, preservation of user data, permissions, paths containing spaces/non-ASCII characters, and absence of writes into system Python.
- Kali packaging must declare external shared-library dependencies and remain compatible with the supported Kali rolling images. APTT must not bundle the entire Kali pentest tool ecosystem; tool availability is detected separately.
- Publish checksums, build provenance, dependency/license inventory, signatures where available, and exact supported OS/build matrix. Missing native artifacts or failed clean-environment launch tests block release.

### Cross-milestone release qualification matrix

A release candidate is not complete based on feature checkboxes alone. Maintain a matrix with platform, architecture, artifact, clean-install result, launch result, GUI/CLI workflow result, localization result, upgrade result, data-preservation result, security checks, and CI run reference.

Minimum release lanes:
- Windows x64: GUI EXE, CLI EXE, installer, Russian and English.
- Kali Linux x64: desktop-integrated GUI application (DEB), standalone CLI ELF, Russian and English.
- Source/developer installation: documented separately and never presented as the ordinary end-user release path.
- Headless CLI lane: CLI works without GUI/display server and without LLM.
- Offline/degraded lane: core local analysis and existing project access remain usable when optional providers or external intelligence sources are unavailable.

Release gates must include project/engagement isolation, Scope audit-metadata integrity, task recovery, evidence provenance, PoC lifecycle state correctness, session-state correctness, backup/restore, localization completeness, and no-LLM operation.

### APTT identity migration completion criteria

The public identity has already moved to APTT, but the internal src/vre namespace and legacy references may remain during migration. Do not claim the migration is complete until:

- Public imports, package metadata, executable names, environment variables, database defaults, API metadata, logs, reports, documentation, examples, tests, and CI consistently use APTT.
- Internal modules have been migrated to the canonical aptt namespace, or each remaining legacy module has a documented, time-bounded compatibility reason and a removal condition.
- Compatibility imports are covered by tests and do not create duplicate state, circular imports, or divergent configuration.
- User-facing errors and persisted metadata do not unexpectedly expose VRE branding. Existing user data is migrated or read compatibly without loss.
- The old namespace is removed only after import/API compatibility tests and migration tests pass; repository rename is a separate repository-administration decision and is not implied by package migration.

### Audit and roadmap maintenance

- Keep one canonical checklist item per deliverable. Cross-references may point to that item but must not create duplicate completion states.
- When a requirement is refined, update the authoritative section and its milestone/quality-gate references in the same change.
- Mark implemented items complete only from repository evidence (code, tests, docs, CI); roadmap intent and prior conversational agreement are not implementation evidence.
- Before declaring the roadmap fully approved, run a final consistency pass for duplicate requirements, conflicting state names, milestone ownership, unsupported assumptions, and acceptance criteria with no corresponding implementation task.
- This audit establishes clarified requirements and governance; it does not assert that planned features have already been implemented.

## Implementation order
1. Complete Milestone 7 (Guided follow-up reconnaissance) in APTT Core.
2. Revisit and complete every remaining required unchecked item in Milestones 0–6 in dependency order.
3. Complete the standalone product gates: Core/CLI headless parity, supported workflow integration and recovery, then the deferred Tauri 2 + React + TypeScript GUI migration and autonomous native desktop packaging.
4. Complete Milestone 8 (optional local LLM integration) only after the standalone application, its Core workflows, CLI, GUI, reports, security gates, and tests are stable and accepted.

Do not expand GUI features or begin the Tauri migration before steps 1–2 and the documented Core exit gates are met. The existing PySide6 client is transitional and receives only critical fixes/maintenance until then. Milestone 8 must not become a prerequisite for any core APTT capability.

## Historical implementation snapshot — 2026-12-04

This section records the current implementation boundary; milestone checkboxes
below remain the source of truth for individual acceptance items.

- The installable Linux CLI, Compose runtime, PostgreSQL migrations, API, and
  asynchronous Worker are available. Linux and Windows launchers now use the
  same quiet daily-use contract: no image rebuilds, migration reruns, or
  Compose lifecycle summaries during ordinary CLI commands.
- Persistent Projects, Engagements, reports, recommendation history, task
  lifecycle, Scope policy versions/decisions, and Nmap task artifacts are
  implemented through PostgreSQL and exposed through the available CLI/API
  surfaces.
- An initial project asset registry is now available: canonical identities are
  reused within a Project, while explicit Engagement links and append-only
  observation provenance remain isolated per campaign. CLI/API add, list, show,
  and observation-history operations are implemented; saved reports automatically
  synchronize parsed hosts/services into the selected Engagement's inventory.
  The evidence-backed relationship store now has API and CLI surfaces: typed engagement-scoped edges retain source reference, confidence, structured evidence, and timestamps; both endpoints must already belong to the same active Engagement and Project. Exact SBOM-to-runtime component attribution is now persisted in the engagement asset graph; Attack Graph consumption and attack-path integration remain incomplete.
- A first engagement finding registry is implemented alongside immutable report
  snapshots: stable source-aware IDs, repeated-report aggregation, isolated
  lifecycle states, append-only analyst transition events, and CLI/API
  list/update/history operations. Cross-source semantic duplicate review,
  analyst notes, and evidence attachment workflows remain open.
- The initial unified timeline now combines report, task, Scope decision, asset
  observation, and finding lifecycle events and is available through CLI/API.
  Broader event coverage, filtering, search, and GUI timeline views remain open.
- A native PySide6 GUI shell now connects through the HTTP API and exposes
  project/engagement selectors, assets, findings, recommendations, tasks,
  reports, timeline, and tool views, plus basic create/update actions. Complete
  GUI workflows, artifacts, connection profiles, and installers remain open.
- The Worker currently executes only the bounded Nmap quick_tcp path and
  authorized per-port service detection. The wider tool registry is a
  capability catalog, not a set of runnable adapters.
- GUI, complete target/asset graph, full Scope Manager, multi-domain execution,
  PoC lifecycle/generation, session/C2 management, complete report exports,
  native platform packages, and optional LLM integration remain roadmap work.
- Scope remains optional through explicit Scoped and Unscoped Engagement
  modes. Unscoped bypasses only Scope target allowlist matching. APTT does not
  ask for or record an in-app legal-authorization attestation; legal
  responsibility remains with the operator and is documented separately.
- LLM integration remains the final optional layer and must not become a
  dependency of Core, CLI, GUI, or deterministic planning.

## Project readiness snapshot — 2026-12-30

**Overall readiness: 56% (55.96% unrounded).** This is the same weighted functional snapshot last materially reassessed on 2026-12-29 and re-qualified on 2026-12-30 against `463074892ebb021a57b72935b19a25b79d10d3b6`. CI run [52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579) passed 2,032 tests, Ruff, PostgreSQL schema/migrations, Windows Installer, Fuzz Smoke and container build. The 2026-12-30 PEM-output redaction hardening improves reliability but does not add a separately weighted product capability. Stage weights are fixed and sum to 100%; stage percentages are rounded to whole numbers. Only working functionality, integration, positive and negative/boundary tests, documentation, and CI evidence count. Capability catalogs, roadmap-only items, and UI placeholders do not count as implementation.

| Stage | Weight | Readiness | Current assessment |
|---|---:|---:|---|
| Standalone foundation and architecture | 8% | 60% | CLI, PostgreSQL, migrations, API, Worker, and basic installation work; the internal namespace migration, operational resilience, recovery, and full platform/release qualification remain. |
| Reconnaissance and vulnerability intelligence | 8% | 73% | NVD, CISA KEV, OSV, public PoC metadata sources, caching, and some vendor-aware SBOM research are available; additional official sources and broader domain research remain. |
| Normalization, correlation, and evidence | 10% | 60% | Canonical Findings, provenance, SBOM/runtime attribution, shared Nmap/DNSx/HTTPX/Nuclei asset correlation, DNS/HTTP discrepancy review, and persistent unverified Finding-to-network-service links are implemented. The Attack Graph exposes Finding context separately from asset edges; universal cross-domain correlation, identity/access relationships, validated transitions, and evidence-backed impact remain. |
| Projects, Engagements, and assessment workspace | 12% | 49% | Projects, Engagements, assets/observations, findings, recommendations and timeline exist. Engagement Activity now includes PoC start/result events with exact attempt, revision, validation, source digest and linked Task lineage across API, CLI and TUI. Custom route lifecycle and full entity isolation/management remain. |
| Scanners and assessment domains | 10% | 42% | More than 60 tools are catalogued and many scanner formats can be imported; the Worker executes five bounded integrations (Nmap, Subfinder, HTTPX, dnsx, Nuclei). Most catalog entries still lack executable adapters and complete domain workflows. |
| Task Manager, execution, and integrations | 12% | 72% | Five bounded scanner integrations plus the `poc_operator` adapter use PostgreSQL Task attempts, leases, event history and immutable artifacts. Finding-linked PoC Tasks pin the exact revision digest, stream bounded stdout/stderr, retain process metadata and attempt-bound Evidence, and reconcile cancellation or lease loss with the PoC Attempt. Worker recovery does not blindly replay a process whose outcome is uncertain. Dependency-aware scheduling, bounded retry/backoff, distributed Worker capacity/health, robust recovery after abrupt host loss, terminal/session management and uniform future-adapter lifecycle contracts remain. |
| Deterministic Core, Discovery, and Planner | 20% | 61% | Worker-result and reviewed-artifact feedback refresh Discovery; immutable SHA-256-verified PostgreSQL snapshots have monotonic Engagement-local revisions, no-change deduplication, bounded metadata history, and structural revision diffs. Latest snapshots are attempt-scoped. A shared resolver validates source Task/attempt/candidate and immutable plan digest across CLI/API/TUI, and each planner preserves that provenance into saved plans. Explicit plan-to-Task handoffs are deduplicated and persisted with legacy history backfill. Core now declares 14 additional operator-evidence-only operations across seven domains, with explicit inputs, expected evidence, provider branches, profile compatibility, Campaign Discovery/CLI/TUI projection, and CWE follow-up routing. Policy-aware automatic queueing, full iterative Discovery/Classification/Attack Surface, persistent route lifecycle, standalone linking, and cross-domain parallel branches remain. |
| PoC Engine and exploit engineering | 12% | 70% | PoC identity, editable SHA-256 revision history, static validation, independent CVE/CWE context, Finding-guided diagnostic/exploit generation and reviewed public-source import are integrated. CLI Shell, regular CLI, TUI and API support operator-local execution; CLI Shell, TUI and API also support explicitly acknowledged Worker-queued execution for Finding-linked PoCs. The Worker pins and verifies the exact source digest, streams output, records bounded process results and attempt-bound Evidence, and reconciles cancellation/lease loss. Standalone PoCs remain usable without fabricated Engagement, Task or Evidence records; they run locally rather than entering the Finding-linked Worker queue. Output capture is bounded per stream while full-stream SHA-256 and byte counts remain available. Full target compatibility ranking, broader vulnerability-specific exploit coverage, multi-forge source discovery, dependency/runtime validation, repair, CVSS and sandboxed execution remain open. |
| Post-access lifecycle | 5% | 0% | Access Context, sessions/shells, privilege escalation, internal reconnaissance, persistence, post-exploitation, lateral movement, and integrated cleanup/recovery are not implemented. |
| GUI and optional LLM layer | 3% | 0% | An early PySide6 shell exists; the target Tauri 2 + React + TypeScript GUI and LLM client layer are not ready. GUI expansion follows Core completion; LLM remains an optional final layer. |

The overall score is calculated as the sum of `stage weight × stage readiness`, divided by 100. The 2026-12-25 reassessment independently raises Projects/Engagements from 40% to 49%, Task Manager from 59% to 68%, and PoC Engine from 25% to 34%; each +9 stage points contributes 1.08 overall points. The 2026-12-26 PoC reassessment raises PoC Engine from 34% to 61% through three independently verified slices: operator-editable revision workflows across CLI Shell/CLI/TUI/API (+9 stage points), Finding-guided bounded exploit generation with editable fallbacks (+9), and automatic persisted static validation surfaced to clients (+9). The combined +27 stage points contribute 3.24 overall points at the fixed 12% weight. Other stage scores are unchanged. The 2026-12-29 Worker-backed PoC milestone adds nine PoC Engine stage points for explicit Finding-linked queueing, exact-revision execution, streamed output, bounded memory capture with full-stream hashes, cancellation and lease recovery, plus four Task Manager stage points for the new PoC Worker adapter and its persisted lifecycle. The combined contribution is 1.56 overall points; the recalculated weighted score is 55.96%, displayed as **56%**. Percentages are reassessed only when the verified set of criteria changes substantially. README contains the user-facing summary of this same weighted snapshot; this roadmap section is the source of truth for stage weights and scores.

### Readiness update rules

- Do not increase a percentage for a documentation-only change, catalog entry, prototype, or test that does not verify a user workflow.
- A stage may increase only when its agreed functional criteria are completed, including Core integration and the required negative/boundary cases; persistence/recovery and client interfaces are included where relevant.
- A percentage may decrease if a regression is found or previously verified functionality is removed.
- After a substantial reassessment, update this section and the Project Readiness block in README together; change the snapshot date only when the estimate is actually recalculated.
- Milestone checkboxes describe individual criteria and are not an automatic numerator for the readiness percentage. A major stage may include related implementation slices documented later in this roadmap.

## Milestone 0 — Standalone foundation
- [x] Python package and installable CLI
- [x] Input auto-detection and scanner adapters
- [x] File, stdin, API-paste and interactive multiline CLI input
- [x] Human-readable and JSON reports
- [x] FastAPI health and analysis endpoints
- [x] PostgreSQL report history (SQLite retained only as a one-time legacy import source)
- [x] CLI history list/show commands
- [x] HTTP report history endpoints
- [ ] Report export to HTML/Markdown
- [x] Persist the initial Project → Engagement hierarchy, stable identifiers, lifecycle state, and engagement-linked report/recommendation isolation through PostgreSQL, CLI, and local API
- [ ] Complete the workspace → project → engagement → target/asset hierarchy, project catalog, persistent working context, and full project/engagement isolation
- [ ] Target/project/engagement grouping, assessment profiles (black-box / gray-box / white-box), scope boundaries, and tags
- [ ] Configuration wizard and first-run diagnostics
- [ ] Establish the cross-platform PySide6/Qt 6 desktop application shell for Windows and Kali Linux, dark design tokens, sidebar/top-bar/workspace layout, navigation model, global search/command palette, and reusable loading/empty/error states
- [ ] Unified engagement workspace for scope, assets, scans, findings, PoCs, tasks, access contexts, attack paths, timeline, and reports
- [ ] Add persistent contextual tabs and deep links for projects, engagements, targets/assets, findings, PoCs, tasks, sessions, evidence, and reports; restore tabs safely after restart
- [ ] Implement first-release Russian and English GUI localization, OS-language detection, in-app language switching, and complete translation coverage

## Milestone 1 — Reliable intelligence collection

> **2027-01-02 implementation delta (CI qualification pending):** A dedicated GitHub Security Advisories client now queries reviewed advisories by exact CVE ID, preserves GHSA aliases, canonical source URLs and affected-package version ranges, caches bounded responses with a dedicated TTL, retries transient failures, and enriches missing candidate metadata without overriding NVD values. The SBOM workflow evaluates exact package/ecosystem identity and supported numeric npm/PyPI/Cargo ranges per component; unsupported version syntax remains unknown. The per-run CVE query budget is configurable and capped at 100, with a smaller unauthenticated budget and shared per-source request pacing for GitHub and Exploit-DB. The M1 checkbox remains open until the complete CI workflow qualifies this source base.
- [x] NVD API 2.0 exact-CVE and CPE lookup
- [x] CISA KEV enrichment
- [x] GitHub repository metadata search for public PoC references
- [x] Exploit-DB metadata index lookup
- [x] Persistent source-response cache with TTL for NVD and CISA KEV
- [x] Retry/backoff for transient NVD and CISA KEV failures
- [x] NVD request pacing (5 requests/30s without API key; 50 requests/30s with API key)
- [ ] Rate limits and quotas for GitHub, Exploit-DB and additional sources
- [ ] Deterministic recorded fixtures for all source clients
- [x] OSV.dev exact-version PURL advisory lookup and normalized advisory evidence
- [ ] GitHub Security Advisories dedicated source enrichment
- [ ] Vendor advisory source adapters

## Milestone 2 — Evidence-based correlation

> **2027-01-02 implementation delta (CI qualification pending):** Stable Finding identity now deduplicates explicit same-CVE/same-host/same-port reports across scanner sources while keeping no-target CVE reports source-specific and preserving source-specific identity for non-CVE findings. Distinct hosts and ports remain separate. The candidate model now also carries an explainable 0–100 source-evidence coverage score and explicit factor list. Curated scanner/CPE aliases were extended across common application-server, database, search, observability, DNS, proxy, messaging and VPN products, with cross-source identity tests. Its rubric distinguishes NVD, CPE, GHSA, KEV, and unvalidated public PoC metadata; it never changes `affected` or proves target applicability. The M2 checkbox remains open until CI qualifies the regression suite.
- [x] Basic CPE 2.2 to 2.3 normalization
- [x] Parse individual NVD CPE match criteria and evaluate supported dotted-numeric version bounds
- [x] Evaluate complete NVD configuration trees (AND/OR/negation) with tri-state logic; preserve unknown for incomplete CPE inventories
- [ ] Feed complete host-level CPE inventories into configuration evaluation before assigning host applicability
- [ ] Product identity normalization and alias mapping across scanner, CPE, and vendor naming schemes
- [x] Add conservative curated aliases for common service products and deduplicate equivalent keyword lookups
- [x] Add an explicit CPE vendor/product crosswalk for curated products while preserving unknown identities without guessing
- [x] Detect conflicts between high-confidence scanner product aliases and curated CPE identities without overriding either source
- [ ] Linux distribution package revision/backport awareness
- [ ] Explainable confidence score and evidence trail
- [ ] Deduplicate CVEs across scanner findings and service fingerprints

## Milestone 3 — PoC and exploit intelligence

> **Historical implementation progress (2026-12-27; superseded by the 2026-12-30 current-state audit):** Added per-CWE and per-CVE editable request templates for every identifier declared by a Finding. CWE templates reuse the Planner's curated weakness rules and fall back to an identifier-specific generic profile for valid uncatalogued IDs; CVE templates embed linked report description, severity, CVSS, affected state and public PoC references when present. Shared PoC Engine persists one revision per identifier with Finding/report/Evidence lineage and static validation. The workflow is available through CLI/CLI Shell, API and the TUI Workbench. The verification-pending note from this dated entry is historical; see [current-state audit](current-state-audit.md) for the current CI result and remaining capability boundaries.

> **Previous implementation progress (2026-12-26):** Added bounded GitHub repository metadata search by CVE/CWE/product terms, returning only unverified research leads; added exact-file source inspection/import with HTTPS redirect rejection, size/timeout limits, UTF-8 checks, source SHA-256 and repository/ref provenance, GitHub SPDX license metadata, Python AST/static-indicator review, and explicit source/license acknowledgements. API, CLI/CLI Shell and TUI expose the workflow; no source is executed. Multi-forge adapters, license compatibility analysis and target applicability ranking remain open. Added an API-accessible generation-context assessment that keeps CVE and CWE tracks independent, identifies unresolved identifiers and required evidence, and explicitly lists facts that must not be inferred. Added deterministic HTTP diagnostic source generation with seven templates: status, response header, bounded body marker, CWE-79 reflected marker, CWE-693 browser security headers, CWE-614/CWE-1004 cookie attributes and CWE-942 controlled CORS origin. Each weakness-specific template requires matching CWE context; scripts use bounded timeouts/response reads, do not follow redirects, reject URL credentials, and are never executed by APTT. Immutable generated_diagnostic revisions retain source digest, template/CWE provenance, static validation contracts and structured usage guides. The API generation endpoint performs no network requests and never executes generated source. This remains constrained diagnostic generation rather than exploit generation; Finding-context template selection now maps explicit scanner/active-hypothesis CWE IDs to supported diagnostic templates, preserves independent CVE and Evidence provenance, and reports unsupported CWE/missing-input cases without guessing. Target applicability ranking, dependency/runtime validation and sandboxed execution remain open.
- [x] Public PoC reference discovery
- [x] NVD Exploit-tagged references
- [ ] Repository/link metadata inspection, source provenance, and stale-link detection
- [ ] Relevance ranking by CVE, product, version, platform, architecture, prerequisites, and exploit conditions
- [ ] Explicit states: reference found / PoC reviewed / technically assessed / lab-validated / known exploited; never conflate a public reference with a working exploit
- [ ] Keep PoC research and generation explicitly dual-track: CVE-driven PoCs for specific catalogued vulnerabilities and CWE-driven PoCs for weakness-class findings, including CWE-only cases with no applicable CVE.
- [ ] Generate a distinct editable PoC template for every CWE and CVE identifier attached to a Finding, using curated CWE guidance and linked CVE report metadata with an explicit generic profile for valid uncatalogued CWE IDs.
- [ ] Expose the same per-identifier template generation from Stage Hub/CLI Shell, CLI, TUI and API; persist each source as an editable revision with Finding/report provenance and static validation.

- [ ] Implement one shared PoC Generation & Execution Engine with separate CVE and CWE context builders; do not make CWE generation a thin wrapper around CVE lookup or require a CVE for CWE-driven work.
- [ ] For CWE-driven generation, bind the PoC to the selected CWE variant, affected component/technology, concrete evidence, input/control-flow or trust-boundary context, principal/authorization model, preconditions, and expected diagnostic/exploit outcome; request missing evidence instead of fabricating target details.
- [ ] For CVE-driven generation, preserve product/version/build applicability, vendor advisories, CPE/backport context, exploit conditions, and supported CWE relationships without conflating the identifiers.
- [ ] PoC artifact model covering source, dependencies, setup, parameters, expected behavior, limitations, and validation evidence
- [ ] Distinguish diagnostic/verification PoCs from full exploit PoCs
- [ ] Generate diagnostic PoCs when existing verification coverage is missing and sufficient evidence exists
- [ ] Provide Exploit PoC generation whether or not a public PoC already exists; use all supplied context and clearly label assumptions, unknowns, compatibility confidence, and technical limitations without treating incomplete evidence as a generation restriction
- [ ] Extend PoC outcome planning to distinguish diagnostic response, one-shot command execution, non-interactive channel, and interactive shell/session; support evidence-based assessment of reverse, bind, authenticated, and agent-mediated access options where relevant
- [ ] Define a PoC-to-session contract: explicit prerequisites and network assumptions, separately approved execution, independently observed callback/session evidence, provenance linking, and no automatic promotion from command execution to an established session
- [ ] Add tests and fixtures for callback absent/late/unexpected, listener unavailable, egress blocked, wrong target, session established but command channel unresponsive, and clean session closure
- [ ] Generated exploit PoCs must be accompanied by a clear risk warning describing potential availability, integrity, confidentiality, and data-impact consequences; do not add mandatory sandboxing or extra generation-confirmation gates beyond the warning
- [ ] Generate a usage guide for each generated PoC: prerequisites, dependencies, configuration, parameters, invocation, expected output, troubleshooting, limitations, and cleanup/recovery notes
- [ ] Track generated PoC provenance and validation state; distinguish static/code checks from successful runtime validation
- [ ] Keep PoC generation separate from PoC execution; never silently execute downloaded or generated code

## Milestone 4 — Research workspace

> **Implementation note (2026-12-04):** The first asset-inventory foundation and engagement finding registry are in place: project-level canonical asset identity, explicit engagement links, immutable engagement-scoped observations, report-driven host inventory synchronization, stable finding IDs, repeated-report aggregation, and initial CLI/API lifecycle operations. The milestone remains incomplete: full target/asset graph, reviewed cross-engagement correlation, finding notes/evidence attachments, access contexts, lifecycle coverage, and the persistent GUI workspace are still open.
- [ ] Projects, targets, assets, and engagements with per-target assessment profile and optional technical Scope
- [ ] Implement project/engagement ownership and data-isolation rules; support multiple engagements per project without inheriting scope, credentials, approvals, or task policy
- [ ] Link targets/assets and evidence across engagements through reviewed correlation while preserving engagement-specific provenance, authorization, and validation state
- [ ] Keep all lifecycle stages, internal discovery, privilege escalation, and lateral-movement transitions in the same engagement when they belong to the same authorized campaign
- [ ] Implement persistent GUI workspace foundation: dashboard, project/engagement switcher, engagement overview, contextual tabs, asset/finding/evidence detail layouts, and shared navigation state
- [ ] Implement GUI views for asset inventory, findings, CVE research, evidence provenance, engagement timeline, and report history using shared Core records
- [ ] Shared asset/evidence model for external observations, authenticated observations, internal inventories, source-code findings, configuration evidence, access contexts, persistence assessments, post-exploitation observations, and cleanup records
- [ ] Access Context Manager: track host/asset, principal, access mechanism, authentication context, privilege level, confirmed capabilities, timestamps, provenance, and unknowns; support multiple contexts and transitions
- [ ] Represent the assessment lifecycle from external reconnaissance through initial access, internal reconnaissance, privilege escalation, persistence assessment, post-exploitation, lateral-movement research, cleanup, and reporting
- [ ] Support arbitrary lifecycle entry: start any phase or individual workflow step without completing preceding phases; ingest existing evidence and resume work in-place
- [ ] Persist selected entry point, phase/step progress, task dependencies, imported context, and evidence lineage so any workflow can resume after restart
- [ ] Allow evidence-based reporting at any point, with explicit coverage gaps and incomplete/unassessed stages
- [ ] Evidence-linked attack graph connecting assets, services, findings, identities, access contexts, privilege boundaries, trust relationships, and candidate/confirmed paths
- [ ] Track assessment coverage by domain, access level, collection method, and evidence freshness
- [ ] Timeline of scans, findings, access transitions, persistence tests, cleanup events, and analyst decisions
- [ ] Semantic duplicate-check prevention
- [ ] Finding lifecycle: new / confirmed / false positive / accepted / fixed
- [ ] Notes, evidence attachments, and analyst annotations
- [x] Compare saved reports and detect service/finding/CVE changes

## Milestone 5 — Scanner and asset coverage
- [x] Nmap normal/XML/grepable
- [x] Nmap normal host metadata, service states, NSE, TLS/HTTP evidence, identity hints and unknown-service fingerprints
- [x] Nuclei JSON/JSONL/text
- [x] SARIF, Trivy, Nessus, ZAP, SQLmap, WhatWeb, Masscan
- [x] Nikto, Burp Suite XML, Greenbone/OpenVAS XML
- [x] Grype and OSV-Scanner JSON
- [x] CycloneDX JSON and SPDX 2.2/2.3 SBOM import, component asset persistence, and report-linked advisory provenance
- [ ] Dependency-Check and additional SCA formats
- [ ] Windows/Linux endpoint inventory and assessment exports, including users/groups, privileges, services/processes, packages, scheduled tasks, file permissions, network configuration, and security-control telemetry where available
- [ ] Linux/Windows internal reconnaissance and privilege-assessment result imports (including structured/manual exports from tools such as LinPEAS, WinPEAS, and osquery); preserve raw source output and collection context
- [ ] Persistence-assessment evidence imports: authorized configuration audits, endpoint telemetry, and benign validation outcomes
- [ ] Post-exploitation evidence imports for host, identity, application, permitted data-exposure, and network-relationship observations
- [ ] Cleanup/recovery records and artifact inventory imports
- [ ] Active Directory assessment imports
- [ ] Wireless assessment imports (survey, configuration audit, and authorized assessment exports)
- [ ] Mobile assessment imports (Android/iOS static and dynamic analysis reports)
- [ ] Cloud assessment imports (AWS/Azure/GCP posture, IAM, network, and storage findings)
- [ ] Container and Kubernetes assessment imports (image, runtime, orchestration, and configuration findings)
- [ ] IoT/embedded/firmware assessment imports
- [ ] Database security assessment imports
- [ ] Network-device and firewall configuration/audit imports
- [ ] Source-code and secret-scanning imports (SAST, SCA, secrets, IaC, and code-quality security findings)
- [ ] Normalize findings from manual testing and consultant-provided evidence without requiring a scanner-specific format

## Milestone 6 — Usability and integrations

> **Implementation note (2026-12-04):** The first native asynchronous Worker is now implemented for Nmap `quick_tcp` on literal IP targets, followed by TCP `-sV --version-light` detection of discovered open ports with individual preflight and execution-time Scope decisions: PostgreSQL task claiming/leases, heartbeat renewal, bounded concurrency, dispatch-time policy revalidation, cancellation polling with executor process-group termination, stale-lease recovery without automatic replay, detected tool-version recording, and immutable attempt-versioned raw XML/stderr/normalized JSON/report artifacts with SHA-256 provenance. Parsed scans now pass through deterministic CVE/service research and the follow-up planner, and save an Engagement-linked report. Hostnames/CIDRs remain blocked until DNS/range matching is bound to Scope. CLI and Compose launch paths exist. The Worker does not complete this milestone: additional tool adapters, robust OS-process recovery after abrupt native Worker death, task dependencies/priorities/progress, and the broader import/enrichment/report job types remain open. Artifact metadata and raw-byte retrieval are available through CLI/API.
- [ ] Rich terminal output, filtering, and severity summaries
- [ ] Implement Russian/English CLI localization (--lang, APTT_LANG, system-locale fallback), localized help/errors/recommendations/reports, and locale-independent JSON contracts
- [x] Implement engagement-level Manual / Assisted / Automated operating modes and initial task-dispatch semantics; per-task overrides and richer workflow policies remain open
- [x] Implement the initial PostgreSQL Task Manager: idempotent task creation, lifecycle transitions, append-only events, approval/start semantics, operator-reviewed retries, cancellation requests, worker leases, and artifact links
- [ ] Complete Task Manager queues with dependencies, priorities, detailed progress, and richer evidence/recommendation orchestration
- [x] Implement the asynchronous PostgreSQL Worker for the bounded Nmap quick_tcp path, per-port service detection, lease renewal, cancellation, stale-lease recovery without automatic replay, and immutable task artifacts
- [ ] Extend Worker execution to imports, enrichment, general analysis/report jobs, and additional validated tool adapters
- [ ] Terminal Manager for launching supported local tools, capturing stdout/stderr/exit status, associating output with tasks, and managing interactive local terminals
- [ ] Separate management of optional authenticated remote-host connections and local tool terminals
- [ ] Add a Session & C2 Integration Manager for authorized reverse/bind shell, authenticated shell, and agent/C2 session workflows; keep listener/controller configuration, session lifecycle, and local terminals as distinct entities
- [ ] Add explicit session lifecycle states (listener configured/started, callback observed, session established, channel responsive, disconnected/expired/closed, failed, rejected) with evidence and task/PoC provenance
- [ ] Require scope/action revalidation and explicit operator approval before listener activation, exploit-triggered callbacks, session commands, or C2 tasking; provide bounded lifetime, emergency stop, and cleanup/recovery records
- [ ] Add GUI session workspace with active/closed sessions, transport, target, principal, privilege, originating task/PoC, connection state, capabilities, and auditable operator actions
- [ ] Tool Integration Layer with common adapter contracts for discovery, version/capability checks, invocation, output collection, and raw artifact retention
- [ ] Watched-directory ingestion for new/changed scanner artifacts, with deduplication and import status
- [ ] Optional remote result-submission/collector adapters; no mandatory permanent listener or resident agent
- [ ] Event-driven feedback loop from new evidence through normalization, correlation, coverage and attack-graph refresh, and planner reevaluation
- [ ] Engagement setup wizard for black-box / gray-box / white-box profiles, optional technical Scope, exclusions, credentials context, and permitted test categories
- [ ] Add Scope wizard step with target inclusions/exclusions, time windows, permitted action categories, per-target overrides, and preflight summary; do not collect or confirm legal authorization
- [ ] Add explicit-scope (default) and unrestricted-target-scope modes with persistent visibility, exclusions, and clear action/impact limits. Do not add legal authorization confirmation or consent gates; show the legal-responsibility notice in product documentation only.
- [ ] Expand advisory Scope matching for DNS, redirects, resolved targets, policy version, action category and time-window metadata; out-of-scope/missing-policy results must remain non-blocking
- [x] Add the reusable PostgreSQL-backed execution-time Scope audit foundation: verify persisted task/engagement/target/action/port/protocol/third-party lineage, re-evaluate the latest immutable policy, persist the fresh advisory decision, and continue execution regardless of allow/mismatch. This primitive is injectable into the subprocess executor; it does not create a permission gate.
- [x] Add PostgreSQL-backed versioned Scope policy snapshots, immutable decision history, and stale-task policy revalidation in the current Nmap Worker path
- [ ] Add emergency stop for active tasks and universal enforcement across future adapters
- [ ] Add optional per-engagement/per-target operator preferences for planning/reporting; do not turn them into product permission or approval gates
- [ ] Add Assessment Visibility settings: Standard, Low-impact/Low-noise, and Controlled detection validation; bounded rate/concurrency/scheduling/collection/retry controls and adapter capability disclosure
- [ ] Add rules-of-engagement fields for SOC notification, test window, emergency contacts, permitted source addresses, expected telemetry, detection-validation objective, and recovery plan
- [ ] Ensure low-observability settings never bypass scope/approval controls or suppress operator audit records
- [ ] Add ATT&CK-mapped Stealth & Indicator Management: technique/sub-technique registry (including T1070 Indicator Removal), platform-aware command/procedure generation, Simulation/Controlled Execution/Analysis modes, explicit per-target approvals, impact disclosure, recovery planning, and immutable external audit
- [ ] Coverage matrix showing tested / partially tested / not tested / not applicable, without treating missing evidence as proof of safety
- [ ] HTML/Markdown/PDF report generation, including CVSS estimate/vector/rationale, PoC state, evidence references, access-context history, privilege transitions, persistence assessment, post-exploitation coverage, lateral-movement paths, and cleanup status
- [ ] Complete APTT GUI navigation and workspace sections defined in the GUI specification; implement each page against available Core capabilities and visibly mark unavailable future capabilities
- [ ] Implement PoC Lab, task queue, managed terminals, remote access-context/session views, attack-path graph, evidence/activity browser, tool integrations, report builder, ATT&CK knowledge, and settings screens
- [ ] Implement consistent dark-first design system across all GUI components; no gradients, glassmorphism, glow, decorative backgrounds, or mixed system-default controls
- [ ] Add responsive/resizable panels, contextual inspector, global search, command palette, saved views, keyboard shortcuts, density preferences, and navigation/workspace restoration
- [ ] Add GUI accessibility, visual-regression, navigation, policy-denial, lifecycle, large-data, and restart/reconnect tests
- [x] Provide the initial Windows PowerShell installer/updater for the Docker Compose runtime, preserving .env and the PostgreSQL volume
- [ ] Provide production Windows x64 Tauri desktop and CLI packages with signed installer, upgrade/uninstall, logs, managed local PostgreSQL/Worker runtime, and user-data preservation
- [x] Provide the initial Kali/Linux Compose-based CLI installation and update path
- [ ] Provide Kali Linux x64 Tauri GUI DEB package and native CLI distribution; evaluate optional AppImage distribution
- [ ] Add platform adapters and runtime capability detection for paths, process execution, terminals, secure storage, and external tools
- [ ] Deliver the Tauri 2 desktop packaging/distribution path and managed local runtime lifecycle defined in the GUI Technology Decision; keep any local web interface as an optional access surface rather than a substitute for the integrated GUI
- [ ] Add Windows/Kali/macOS CI and release qualification for Tauri clean install, launch, CLI, managed runtime, upgrade, localization, and representative workflows
- [ ] Complete Tauri/Rust crate, React/TypeScript/npm dependency, WebView, and third-party license review; publish an SBOM/dependency-license inventory
- [ ] Complete Russian and English localization of GUI, CLI, Core messages, and report templates; test translation completeness and stable machine-readable output
- [ ] Stable, versioned OpenAPI contract
- [x] Require a bearer token for the current local API surface
- [ ] Complete request limits, authenticated user identities/roles, token rotation, TLS, and the remaining security controls before LAN exposure
- [ ] Prepare stable API and machine-readable response contracts for later LLM integrations
- [x] Initial Windows PowerShell bootstrapper and fast-forward-only update path for the Compose deployment
- [ ] Production installer diagnostics/log collection, native application packaging, uninstall, and automated backup/restore
- [ ] Implement project/workspace backup, restore preview, integrity manifests, schema migrations, interrupted-task recovery, and retention/archive behavior
- [ ] Complete threat model, secure credential storage, secrets redaction, worker/tool isolation, secure session storage, and tamper-evident audit controls
- [ ] Complete CLI functional parity and non-interactive automation contract for every supported Core workflow
- [ ] Complete API functional parity, versioning, authentication, authorization, idempotency, and contract tests
- [ ] Complete versioned plugin/adapter contracts, capability manifests, registry, compatibility checks, and failure isolation

## Milestone 7 — Guided follow-up reconnaissance (APTT Core; no LLM dependency)
- [x] Build the declarative Tool Capability Registry for domain/action/platform/import-format coverage; distinguish import-only, command-guidance, and executable adapters, and never imply a binary is installed or executable merely because it is catalogued.
- [x] Integrate an explainable, deterministic capability-selection layer into follow-up planning and CLI reports; filter by domain/action/platform, honor compatible preferred tools, preserve no-match states, and explicitly expose integration maturity and adapter readiness. This does not yet execute tools or enforce engagement scope.
- [x] Expand the candidate catalog to 60+ tools across network, web/API, AD/identity, Linux/Windows, Wi-Fi/Bluetooth, mobile, cloud, containers/Kubernetes, source/dependencies, packet analysis, password auditing, and firmware; all newly added candidates remain explicitly catalog-only until validated adapters and tests exist.
- [x] Persist the Project → Engagement workspace foundation with stable identifiers, lifecycle state, assessment profile, operating mode, objective, and a declared scope record; expose create/list/status operations through CLI and local API.
- [x] Complete and CI-verify direct project and engagement detail/retrieval operations through CLI and local API.
- [x] Bind reports and recommendation lifecycle state to an explicit engagement; isolate recommendation status by engagement and retain legacy unassigned report history without silently assigning it to a new workspace.
- [x] Reject new report writes to unknown, closed, or archived engagements; preserve historical records when an engagement is closed or archived.
- [x] Keep Scope metadata distinct from legal authorization: storing inclusions/exclusions and recording match/mismatch results must never be represented as runtime permission enforcement.
- [x] Keep vulnerability intelligence explicitly dual-track: CVE-based product vulnerability research and CWE-based weakness-class research are complementary workflows, not substitutes for one another.
- [x] Preserve the existing CVE definition and workflow: a CVE is an identifier for a specific publicly catalogued vulnerability; continue product/version/CPE/vendor-advisory/NVD/PoC applicability research and the existing no-CVE workflow without redefining CVE as a weakness class.
- [ ] Add CWE intelligence as a separate first-class weakness taxonomy: map observed behavior, code/configuration patterns, protocol behavior, and assessment evidence to candidate CWE identifiers, descriptions, relationships, and domain-specific detection/validation guidance.
- [x] Support CWE-first findings when no CVE exists or is applicable; a CWE mapping is a weakness-class hypothesis/classification, not proof of a vulnerability, a CVE, exploitability, or impact.
- [x] Correlate CWE and CVE when evidence supports both: a finding may reference one or more CWEs and zero or more CVEs; preserve their distinct identifiers, meanings, provenance, applicability, and confidence. Never manufacture a CVE from a CWE or downgrade/replace an existing CVE workflow with CWE lookup.

> **Implementation progress (2026-12-10, structured CWE context):** Persistent CWE hypothesis records now include an explicit assessment domain, affected-asset references, prerequisites, and alternative explanations, in addition to existing evidence provenance, component context, missing evidence, validation guidance, confidence, and independent lifecycle. New fields are backed by PostgreSQL migration 0032 and report-ingestion regression tests. This is context enrichment only: it does not mark a candidate diagnostically confirmed or prove exploitability.\n\n> **Implementation progress (2026-12-10, multi-domain CWE expansion):** Added high-specificity, low-confidence CWE indicators for TLS certificate validation (CWE-295), cleartext transmission (CWE-319), weak password policy (CWE-521), exported Android components (CWE-926), custom URL/deep-link authorization (CWE-939), untrusted deserialization (CWE-502), unquoted Windows service paths (CWE-428), weak cryptographic algorithms (CWE-327), and inadequate key strength (CWE-326). Extended privilege-management indicators for Active Directory delegation/DCSync and hard-coded credential indicators for firmware and SNMP; added Wi-Fi/Bluetooth weak-encryption indicators. Added positive/negative rule tests plus PostgreSQL report-ingestion coverage proving that inferred candidates are persisted with source-report provenance and remain proposals. This broadens network, identity/AD, Windows, mobile, source-code, and IoT/firmware triage; Wi-Fi/Bluetooth, deeper database/appliance coverage, structured alternative explanations, and diagnostic confirmation remain open.\n\n> **Implementation progress (2026-12-10, dual-track regression qualification):** Scanner report ingestion now materializes engagement-scoped CWE hypotheses independently from the existing CVE fields. Added regression coverage for CVE-only findings (no synthetic CWE), CWE-only findings (no synthetic CVE), and findings carrying both identifiers. CVE applicability/research remains product/version-oriented; CWE remains a weakness-class hypothesis with independent provenance and lifecycle. This closes the dual-track separation and interoperability criteria, but does not complete broad CWE intelligence or diagnostic confirmation.
> **Implementation progress (2026-12-19, cloud/database/container CWE indicators):** Added low-confidence, provenance-preserving candidates for public cloud-storage read exposure (CWE-732), database default credentials (CWE-798), unencrypted database connections (CWE-319), and privileged/root container execution (CWE-250). Added domain-specific attribution and positive/negative tests. These are narrow evidence indicators only; effective permissions, runtime context, component identity, and impact still require independent validation. The broad multi-domain CWE acceptance item remains open.

- [ ] Add evidence-driven CWE hypothesis generation across Web/API, network services/protocols, Linux/Windows, AD/identity, mobile, Wi-Fi/Bluetooth, cloud, containers/Kubernetes, databases, source code/dependencies, IoT/firmware, and network appliances.
- [ ] Extend Django/DRF object-access analysis beyond view-level lookup indicators: retain identifier-bearing lookup fields, cross-method/reassigned/dynamic queryset alias chains, principal-to-owner expression relationships, serializer relation traversal (related fields, nested serializers, and source mappings), and object-level permission semantics including same-module has_object_permission() comparison context, without treating any single indicator as proof of CWE-639 safety or exploitability. Static DRF lookup_field, lookup_url_kwarg, serializer_class, @action(detail=True), serializer-field, and local object-permission metadata extraction is now implemented; inherited/dynamic/cross-module semantics and authorization proof remain open.
- [ ] For each CWE hypothesis, record affected asset/component, observed evidence, required preconditions, confidence, alternative explanations, missing evidence, domain, and whether it is candidate / not applicable / inconclusive / diagnostically confirmed.
- [ ] Implement separate CVE-driven and CWE-driven PoC context resolution behind one shared generation/execution engine; CVE and CWE may be linked to one finding, but neither is required to manufacture the other.
- [ ] Add a unified PoC lifecycle for CVE-linked and CWE-only findings: discover/review references; make diagnostic PoC generation and validation optional independent steps; preserve evidence and revision provenance; allow full Exploit PoC generation on request without prerequisite confirmations/reviews. Scope is advisory. Before executing an Exploit PoC, show the impact warning and require one explicit user acknowledgement; do not add a separate Scope/action approval gate.
- [ ] Diagnostic PoCs must test the specific weakness condition with bounded impact and explicit success/failure criteria; diagnostic confirmation must not automatically imply full exploitability, privilege gain, access, or impact.
- [ ] Full Exploit PoCs must state the CVE/CWE context, evidence basis, target/platform prerequisites, expected impact, risk, limitations, and complete usage guide; generation, static review, execution, and runtime validation remain separate lifecycle states.
- [ ] If a CWE hypothesis or PoC cannot be validated, explain the missing prerequisites/evidence and create focused follow-up requests rather than marking the weakness confirmed or silently retrying intrusive actions.
> **Implementation progress (2026-12-05):** The first deterministic CWE triage slice now normalizes explicit CWE identifiers, maps supported identifiers to existing reviewed KB articles, and derives clearly labelled, unconfirmed CWE candidates from a small set of high-specificity scanner-text indicators. Planner context retains the distinction between explicit scanner CWE classifications and inferred candidates, adds focused missing-evidence requests, and links the relevant CWE/methodology articles. This is not completion of CWE Intelligence: no persistent CWE hypothesis record, taxonomy-version provenance, source-code/configuration analysis, broad multi-domain ruleset, alternative-explanation model, or diagnostic-confirmation lifecycle exists yet. The associated roadmap acceptance items remain open.

> **Implementation progress (2026-12-05, persistent hypothesis foundation):** A first PostgreSQL-backed CWE hypothesis record and API lifecycle slice now exists. Hypotheses are engagement- and finding-scoped and retain CWE ID/name, optional CWE List version, mapping source (scanner/deterministic/manual), rationale, confidence, evidence references, missing evidence, validation guidance, and independent status. Status changes are append-only audit events. Validation requires high confidence and at least one evidence reference; the linked Finding status remains independent. At this stage the references are not yet resolved to immutable task artifacts. This foundation is not yet automatically populated from scanner or inferred Planner hypotheses and does not provide catalog synchronization or broad CWE search. The wider CWE Intelligence acceptance items remain open.\n\n> **Implementation progress (2026-12-05, authorization CWE refinement):** Deterministic scanner-wording rules now distinguish candidate CWE-862 (Missing Authorization), CWE-863 (Incorrect Authorization), and CWE-639 (user-controlled object-key authorization bypass). Each mapping carries separate evidence gaps and validation guidance while sharing the reviewed authorization-testing KB article. Generic authorization wording does not trigger a specific CWE candidate; all wording-derived candidates remain low-confidence and unconfirmed. This remains a narrow scanner-text triage improvement, not broad authorization analysis or a persistent CWE hypothesis lifecycle.

> **Implementation progress (2026-12-05, provenance refinement):** Wording-derived CWE candidates now retain per-finding provenance in Planner context (scanner source, source record ID when present, affected host, port, matched URL, and the text field that triggered the rule). These candidates carry an explicitly low confidence label and remain unconfirmed. Provenance is limited to imported scanner finding metadata; it is not yet a durable Evidence entity or a complete asset/component attribution model.

- [x] Add CWE taxonomy/version provenance and mapping tests; retain stable CWE identifiers in storage, API, CLI JSON, reports, and cross-language interfaces. Scanner-declared list versions are preserved only when valid metadata is supplied; deterministic APTT mappings are pinned to the reviewed MITRE CWE List 5.0 baseline; unknown scanner versions remain unknown.
- [ ] Add Assessment Discovery Engine and initial-entry-point handling for network, web/API, mobile, Wi-Fi, Bluetooth, endpoint, cloud, container/Kubernetes, source-code/SBOM, IoT/firmware, network appliances, databases, and manual/unknown evidence
- [ ] Implement arbitrary-entry workflow planning in Core: accept a selected lifecycle phase or individual step as the starting point; do not require or auto-run preceding phases
- [ ] Evaluate only the selected operation's real prerequisites; identify exact missing inputs and request them or generate focused evidence-collection tasks
- [ ] Support evidence-driven backward, forward, and parallel workflow branching across domains while preserving Engagement, asset, task, and evidence lineage
- [ ] Make entry-point selection, prerequisite inspection, continuation/resume, and partial reporting equivalent across GUI and CLI; report coverage gaps without requiring lifecycle completion
- [ ] Add Asset Classification Engine with confidence, provenance, timestamps, contradictory evidence, and explicit unknown/not-observed/not-tested/not-applicable/unsupported/out-of-scope states
- [ ] Preserve project and engagement context throughout discovery; correlate newly discovered internal assets into the current engagement only after scope evaluation
- [ ] Add Attack Surface Mapper and Domain Workflow Registry; support multiple workflows per asset and correlate multiple entry points into one engagement graph
- [ ] Implement iterative discovery: collect → normalize → classify → identify gaps → plan → collect → update
- [ ] Enforce scope and visibility policies during discovery and follow-up planning; discovered relationships must not silently expand authorization
- [ ] Add controlled detection-validation workflows with predefined objectives, expected telemetry, approved action, time window, success criteria, and cleanup/recovery evidence
- [x] Model initial evidence gaps for open services with missing product/version data, hosts with no parsed services, and filtered/closed-only port results
- [ ] Expand evidence-gap modeling to incomplete banners, ambiguous protocols, service-specific missing metadata, and routing/firewall hypotheses
- [ ] Make evidence-gap analysis independent of Nmap and reusable across network, web, API, identity, endpoint, wireless, mobile, cloud, container, database, source-code, dependency, persistence, post-exploitation, and cleanup domains
- [ ] Make the planner assessment-profile-aware: recommend only evidence collection compatible with the target's black-box / gray-box / white-box access level and engagement scope
- [x] Add the core recommendation data model and deterministic initial planner for missing product/version data on open services and missing TCP coverage on hosts with no parsed services
- [x] Generate structured follow-up recommendations with reason, target, missing data, objective, tool, command, expected evidence, priority, status, and next action for the initial supported cases
- [ ] Expand evidence-gap rules across protocols and service families; validate command options against supported tool versions
- [ ] Add a tool capability registry describing supported input/output formats, domains, authentication needs, action categories, version/option constraints, prerequisites, evidence produced, and separate import/execution/planning capabilities
- [x] Add the initial adapter contract: immutable argv-based command specs, tool availability/version probing, bounded process execution, timeout/cancellation/output limits, and a mandatory injected Scope Gate interface.
- [x] Add the initial Nmap adapter for local version detection, validated single-target quick TCP command construction, and XML output normalization with source hashing.
- [x] Add the PostgreSQL-backed execution-time Scope audit: verify task/engagement/target/action/port/protocol lineage, re-evaluate the latest immutable policy, persist the fresh advisory decision, and continue execution regardless of allow/mismatch. DNS/redirect resolution remains useful provenance, not a permission gate.
- [x] Connect the scope-gated Nmap execution service to the PostgreSQL Task Manager and asynchronous Worker: persist preflight decisions, refuse denied targets, execute bounded Nmap quick_tcp and per-port-authorized service detection, normalize XML, and retain task-correlated artifacts. Hostnames/CIDRs and other adapters remain unsupported.
- [ ] Implement a common Tool Integration Layer contract while keeping each adapter independently testable
- [ ] Implement event-driven task orchestration so new evidence can update the engagement and enqueue deduplicated follow-up tasks
- [x] Persist an explicit Core plan-to-Task handoff record with Engagement/plan/Task identity, idempotent plan-level deduplication, source Worker Task attempt/candidate provenance, live Task status and restart-safe history across CLI, API and TUI. This records operator-selected handoffs only; it does not automatically queue or execute recommendations.
- [x] Persist immutable, content-addressed Campaign Discovery snapshots with monotonic Engagement-local revisions, no-change deduplication, SHA-256 integrity verification, bounded history metadata, and structural revision diffs; expose refresh/history/diff across API and CLI and persist TUI/Worker refreshes without creating or executing Tasks.


> **Implementation progress (2026-12-24, complete Worker feedback paging):** Campaign Discovery refresh now reads the full bounded Worker refresh history through stable event-ID keyset pagination instead of silently considering only the newest 200 events. The same complete history is used when rebuilding the post-Task Discovery projection. Paging remains stable when new events arrive concurrently; histories above the explicit 10,000-event safety bound fail visibly rather than producing a partial snapshot. This closes a data-loss edge in iterative Discovery, not the full collection → normalization → classification → planning loop.
The same complete-history resolver is now used by CLI plan creation, API plan creation, the handoff preflight, and post-Worker Discovery refresh. TUI's activity feed intentionally remains a bounded recent-event view; it does not determine candidate freshness or authorize a handoff.

> **Implementation progress (2026-12-23, persistent Campaign Discovery lifecycle):** Added PostgreSQL migration 0050 and an append-only campaign Discovery snapshot store. Each Engagement receives monotonic immutable revisions with SHA-256 integrity verification, a 5 MB bound, row-locked concurrent revision allocation, and unchanged-state deduplication. A shared refresh service composes engagement-owned assets, observations, relationships, reviewed artifact Evidence, current Worker feedback, handoffs, and stage progress; successful Core Worker completion persists the refreshed snapshot as a secondary operation, so snapshot failure cannot change Task success. API and CLI expose explicit refresh, latest-state retrieval, bounded metadata history, and structural revision diffs for assets, coverage, next actions, Worker feedback, and campaign operations. TUI refreshes also persist and display the revision. The diff is descriptive only; no vulnerability is confirmed and no Task is created or executed. The complete collect → normalize → classify → identify gaps → plan → collect loop, automatic collection, policy-aware queueing, custom route lifecycle, and standalone-work linking remain open.

> **Implementation progress (2026-12-17, Worker completion feedback):** Successful Core Worker Task completion now triggers a deterministic Planner refresh. The service revalidates immutable plan lineage and current Task attempt, gathers successful Core Task contexts within the same Engagement, resolves Nmap/Nuclei report evidence through canonical target-bound resolvers, includes only semantically accepted Task artifacts as trusted Evidence, deduplicates candidate projections by operation/entry point, and appends the result to the Task's event history. CLI stage `activity` and TUI Task Events expose the refresh. A refresh failure does not fail the completed Task. This is a result-to-candidate feedback slice only: it does not yet enqueue follow-up Tasks, auto-approve, or execute them; policy-aware deduplicated Task enqueueing and broader domain resolvers remain open.
- [ ] Add Nmap orchestration paths for XML-preferred structured import, normal/grepable import, watched-directory ingestion, and optional direct launch from APTT
- [ ] Add manual, assisted, and automated workflow policies that can be mixed per engagement and fall back to manual evidence requests when integrations are unavailable
- [ ] Implement a Mode Manager with explicit Manual, Assisted, and Automated operating modes selectable per engagement and overridable per task where policy permits. Manual proposes and records operator-run work; Assisted prepares plans/tasks and requests operator confirmation as configured; Automated may execute only policy-eligible, pre-authorized tasks and must pause for any required approval or missing evidence.
- [ ] Keep operating mode separate from Black-box/Gray-box/White-box assessment profile and from execution-impact/noise profile. Support mixed profiles and modes across assets/tasks without changing the engagement authorization boundary.
- [ ] Display the active mode, execution-impact profile, action category, scope decision, approval requirement, and automation eligibility in GUI, CLI, task records, and reports. Mode changes are audited and cannot retroactively authorize queued work.
- [ ] Provide execution-impact profiles and per-task controls for passive collection, low-impact discovery, active scanning, authenticated checks, diagnostic validation, exploit execution, post-access, persistence, lateral validation, and cleanup; actual permissions remain governed by Scope/Policy Engine.
- [ ] Add a multi-tool recommendation planner; Nmap must be one provider among network, web, API, AD, endpoint, wireless, mobile, cloud, container, database, code-analysis, persistence-assessment, and post-exploitation evidence tools
- [ ] Connect planner recommendations to Task Manager so analyst-approved or policy-eligible tasks can be queued, tracked, resumed, and linked to resulting evidence
- [ ] Add domain-specific follow-up workflows for web/API, AD/identity, Linux/Windows, Wi-Fi, mobile, cloud, containers/Kubernetes, databases, IoT, source-code/dependency analysis, persistence assessment, post-exploitation research, lateral-movement research, and cleanup/recovery
- [ ] Add a Network Interception & MITM Assessment workflow covering applicability research and authorized validation for ARP spoofing/poisoning, IPv6 NDP spoofing, DNS spoofing, DHCP spoofing, LLMNR/NBT-NS poisoning, rogue access points/Evil Twin, HTTP(S) proxy interception, TLS trust/configuration weaknesses, and relevant routing/protocol interception scenarios.
- [ ] For each MITM technique, model network prerequisites, topology and trust assumptions, affected segment/assets, required privileges, expected observable evidence, tool capabilities, operational risks, detection opportunities, and safe alternatives; unsupported or unobserved prerequisites remain unknown rather than assumed.
- [ ] Integrate MITM workflows with the Wi-Fi, network, DNS, DHCP, IPv4/IPv6, endpoint, and web/API domain registries; avoid treating MITM as a single generic command or assuming every technique is applicable to every network.
- [ ] Separate passive traffic analysis, simulation/lab validation, controlled active validation, and any traffic interception/modification. Active interception remains subject to technical Scope, action-category, time-window, impact, audit, stop, and recovery controls. Legal permission remains the operator's responsibility; APTT does not request an in-app authorization confirmation.
- [ ] Preserve captured/derived evidence securely with source, timestamps, capture scope, integrity metadata, sensitive-data minimization/redaction, and retention controls; do not collect unrelated third-party traffic.
- [ ] Add initial-access and privilege-escalation workflows that consume the current Access Context and distinguish vulnerability confirmation from actual access/elevation
- [ ] Extend follow-up planning to evaluate whether a confirmed access mechanism can provide a command channel or interactive shell; assess reverse/bind connectivity, authenticated channels, agent/C2 options, target egress/reachability, and platform constraints from evidence rather than assumptions
- [ ] After a confirmed callback/session, ingest session metadata and scoped internal reconnaissance evidence into the same engagement; create a new Access Context only after the session is independently verified
- [ ] When shell/C2 prerequisites are missing or a channel fails, generate specific evidence requests and troubleshooting tasks (for example reachability, listener availability, protocol mismatch, target egress, or privilege constraints) and resume planning when results arrive
- [ ] Keep C2/session workflows optional and adapter-driven; manual shell evidence and non-C2 authenticated sessions remain first-class paths
- [ ] Add Linux and Windows privilege-escalation evidence analysis; correlate local configuration, identity, services, packages, permissions, and applicable vulnerabilities with explicit evidence and confidence
- [ ] Extend PoC discovery and generation workflows to privilege-escalation findings, using the same diagnostic-versus-full-exploit lifecycle and usage-guide requirements as initial-access findings
- [ ] Add Persistence Research workflows to identify relevant persistence exposure, assess required privileges and defensive visibility, and record authorized benign/reversible validation outcomes without treating hypotheses as confirmed persistence
- [ ] Add Post-Exploitation Research workflows for scoped host, identity, application, permitted data-exposure, network, and security-control observations; record coverage and avoid inferring collection or transfer from mere accessibility
- [ ] Add evidence-based lateral-movement and pivot-path analysis across assets, identities, trust relationships, reachability, and permissions; do not infer a successful transition without a new confirmed Access Context
- [ ] Add cleanup/recovery workflow to inventory assessment-created artifacts, record removal/restoration outcomes, and report residual assessment artifacts
- [ ] Support manual analyst tasks and evidence requests when no reliable automated tool or adapter is available
- [x] Add initial service-specific Nmap NSE templates for HTTP(S)/TLS, SSH, SMB, RDP, and LDAP
- [x] Extend initial service-specific templates to DNS, SNMP, MySQL, Microsoft SQL Server, MongoDB, Oracle TNS, and Memcached
- [ ] Validate all Nmap NSE script names/options against the supported Nmap versions and add version-aware fallbacks
- [ ] Generate narrowly scoped commands using the actual discovered hosts and ports; avoid generic command dumps
- [x] Add initial no-open-ports branches for hosts without parsed services, filtered TCP/UDP ports, and closed-only port results
- [ ] Expand the no-open-ports decision tree with host-discovery, routing, firewall, privileges, and scan-method hypotheses
- [x] Add an initial no-CVE workflow that requests Linux distribution/package revision and backport evidence when a completed NVD service lookup (CPE or keyword) returns no candidates
- [ ] Extend the no-CVE workflow to Windows builds, vendor advisories, explicit CPE collection, and PoC-source coverage gaps
- [ ] After a diagnostic PoC confirms a finding, calculate a provisional CVSS assessment from available evidence and show the selected CVSS version, score, severity, vector, parameter-by-parameter rationale, and confidence/unknowns
- [ ] Keep provisional CVSS clearly distinct from vendor/CNA-assigned scores; do not infer missing metrics or treat diagnostic confirmation alone as sufficient to determine every metric
- [ ] Make full Exploit PoC generation directly requestable at any point in the finding/PoC workflow; diagnostic validation and provisional CVSS are optional supporting context, not generation prerequisites
- [ ] Before generation, show the exploit-risk warning and require the user to acknowledge it; after acknowledgement, generate the PoC and provide its complete usage guide without additional PoC-generation approval gates
- [ ] Do not refuse generation merely because evidence is incomplete, a diagnostic has not run, or applicability is not yet confirmed; generate with explicit assumptions/unknowns where possible. If a concrete technical limitation makes the requested artifact impossible to produce, explain that limitation and offer a practical alternative. An unset scope is not a generation blocker.
- [ ] Generalize no-match workflows beyond CVEs: missing web/API coverage, identity evidence, endpoint configuration, cloud posture, dependency provenance, and source-code context
- [ ] Extend no-match research to CWE coverage gaps: distinguish no candidate weakness identified, domain not assessed, insufficient evidence, unsupported technique, and completed checks with no observed issue; absence of a CWE match is not proof of safety.
- [ ] Distinguish tool unavailable, unsupported version, insufficient privileges, out-of-scope, not attempted, inconclusive, and completed states
- [ ] Use explicit states for access and post-access research: candidate, attempted, confirmed, failed, inconclusive, not applicable, and unknown; never infer a successful account/session/privilege transition from a vulnerability finding alone
- [ ] Track persistence assessment separately as not assessed / candidate identified / benign validation attempted / detection observed / not detected in tested coverage / inconclusive / cleanup required / cleanup verified
- [ ] Track post-exploitation and lateral-movement coverage separately from confirmed findings; missing evidence remains unknown, not proof of safety
- [x] Persist recommendation lifecycle status (suggested / executed / inconclusive / completed) across reports and expose analyst updates through the API
- [x] Complete cross-report semantic duplicate suppression: use a stable recommendation identity derived from target/endpoint/protocol/objective, retain immutable per-report snapshots, and expose one engagement-level canonical record with first/last seen, occurrence count, latest report, and current status; do not fuzzy-merge different assets without reliable correlation evidence.
- [x] Add CLI recommendation status-update command (`aptt recommendations set-status`)
- [x] Expose initial core recommendations through CLI text/JSON reports and the analysis API so any client can consume them
- [x] Add regression tests for version-unknown services, no-open-port scans, recommendation status persistence, and initial Linux no-CVE package evidence
- [ ] Add recorded scanner fixtures for ambiguous banners and broader no-CVE/no-PoC source scenarios
- [ ] Add cross-domain fixtures for black-box, gray-box, and white-box engagements, including mixed-access engagements and missing-evidence cases
- [ ] Add fixtures proving CVE and CWE workflows remain distinct and interoperable: CVE-specific product lookup remains intact; CWE-only findings work without CVEs; a CWE mapping never creates a CVE; and one finding can link to both when supported by evidence.
- [ ] Add MITM workflow fixtures for relevant IPv4/IPv6, DNS/DHCP, Wi-Fi, endpoint, and proxy scenarios, including out-of-scope/shared networks, missing prerequisites, passive-only authorization, and controlled-validation approval gates.
- [ ] Add operating-mode tests for Manual / Assisted / Automated selection, per-task overrides, advisory Scope mismatch handling without dispatch denial, restart recovery, and proof that mode changes preserve audit context without imposing product permission gates.
- [ ] Add end-to-end project/engagement isolation fixtures: multiple engagements in one project must not share scope or approvals; one engagement must preserve the complete external-to-internal-to-lateral workflow
- [ ] Add end-to-end fixtures for external discovery → initial access context → internal evidence → privilege-escalation hypothesis/validation → persistence assessment → post-exploitation observations → lateral-path analysis → cleanup and reporting
- [ ] Keep recommendations evidence-driven; distinguish safe fingerprinting from intrusive validation and never claim a suggested command was executed
- [ ] Preserve the full feedback chain from source artifact/tool invocation to normalized evidence, finding, recommendation, task, result, and subsequent planner decision
- [ ] Background execution, terminal disconnects, and application restarts must not lose task state, raw artifacts, or already-ingested evidence
- [ ] A successful diagnostic PoC triggers its own post-validation workflow: update finding evidence/state and calculate a provisional CVSS assessment. It may provide useful context for Exploit PoC generation but must not gate or delay a user-requested generation
- [ ] PoC-generation recommendations must state whether they produce a diagnostic check or a full exploit, what evidence supports generation, and what remains unverified

> **Implementation status reconciliation (2026-12-20):** CVE Intelligence is partially implemented through NVD CVE/CPE/keyword research, CISA KEV, NVD exploit-reference metadata, GitHub/Exploit-DB metadata, OSV PURL/version advisory lookup, and Red Hat CSAF VEX for supported RPM package/product-stream identities. The Linux no-CVE follow-up exists; a separate Windows OS/build/software/hotfix inventory recommendation is regression-tested, while full Windows no-CVE vendor-advisory/CPE/PoC-gap integration remains open. Remaining broader CVE work belongs to M1–M3: GitHub Security Advisories and additional vendor sources, product identity normalization, distro backport handling, confidence/evidence scoring, CVE deduplication, and PoC-reference inspection/ranking. These are not a reason to create a second CVE engine or delay unrelated M7 integration. CWE Intelligence is partially implemented through deterministic multi-domain indicators, provenance, persistent PostgreSQL hypotheses/events, report-ingestion materialization, artifact-backed validation, alternative explanations, and existing Planner follow-up candidates. A bounded Django/DRF context helper emits low-confidence object-access review hypotheses; it is not a general-purpose SAST engine. Finding-linked PoC context now resolves CVE and CWE independently and stores provenance in immutable revisions, but PoC generation, diagnostic validation and execution remain open. Broad evidence-driven CWE coverage, inherited/dynamic/cross-module authorization semantics and Blackbox/Hybrid CWE-639 validation remain open. Extend existing components; do not create duplicate engines. The existing Discovery, Classification, Attack Surface, Domain Workflow Registry, Planner, Worker feedback and Task Handoff foundations are integration targets, not greenfield replacements. The next sequence remains M7-first: finish only direct CVE/CWE-to-PoC and no-CVE follow-up dependencies needed by M7 → iterative Discovery/Classification/Attack Surface integration → evidence-driven Planner/Next Best Action → Recommendation-to-Task/Worker Feedback → Campaign navigation/resume. Defer broader M1–M3 CVE source/correlation breadth to the remaining M0–M6 work after M7, unless a specific M7 dependency is demonstrated. This note does not change or mark any acceptance checkbox complete.
> **Implementation progress (2026-12-23, cross-domain Discovery operation contracts):** Added operator-supplied evidence-intake and dependent review operations for mobile, wireless, endpoint, cloud, database, IoT/firmware, and network-appliance assets. Discovery maps these asset types to domain-specific entry points rather than returning `recognized_no_operations`; deeper reviews declare exact evidence prerequisites, provider branches, and profile compatibility. These remain planning/review contracts only: no domain parser, authenticated collector, radio operation, cloud API integration, or executable adapter is implied. Broad M7 acceptance items remain open pending evidence normalization, persistent workflow state, CLI/API integration, and end-to-end validation. TCP and UDP coverage gaps are now tracked independently in follow-up guidance, and CWE follow-up maps matching mobile, wireless, endpoint, cloud, database, IoT, and network-appliance hypotheses to these domain operations. These remain advisory/manual evidence workflows, not executable adapters.

> **Implementation progress (2026-12-23, cross-domain Discovery operation contracts):** Added operator-supplied evidence-intake and dependent review operations for mobile, wireless, endpoint, cloud, database, IoT/firmware, and network-appliance assets. Discovery maps these assets to domain-specific entry points; deeper reviews declare evidence prerequisites, provider branches, and profile compatibility. These are planning/review contracts only: no domain parser, authenticated collector, radio operation, cloud API integration, or executable adapter is implied. Broad M7 acceptance remains open pending evidence normalization, persistent workflow state, client integration, and end-to-end validation.

## Milestone 8 — Local LLM integration and assisted research workflow (optional client layer)
- [ ] Add a provider abstraction so the core application does not depend on one model runtime or vendor
- [ ] Support local Ollama models through their native API
- [ ] Support LM Studio and other local runtimes exposing an OpenAI-compatible API
- [ ] Define connection settings, model selection, timeouts, health checks, and clear provider-unavailable behavior
- [ ] Publish a stable, versioned tool/API contract for submitting scan output, retrieving reports, researching CVEs, and requesting follow-up recommendations
- [ ] Integrate with Open WebUI using documented API/tool-calling workflows; keep Open WebUI optional
- [ ] Build compact, evidence-linked context packages for LLM prompts instead of sending unbounded raw scan output
- [ ] Return structured results to the chat: affected assets, services, CVEs, applicability state, confidence, evidence, CVSS assessment, PoC references/artifacts and validation states, warnings, and next-step recommendations
- [ ] Let the LLM explain and discuss recommendations already generated by APTT; it must not select evidence gaps or generate authoritative commands in place of the core planner
- [ ] Feed command output back into APTT and re-run deterministic parsing, correlation, and research before the LLM responds again
- [ ] Add an interactive investigation state so chat sessions can reference the same project, target, reports, and recommendation statuses
- [ ] Add LLM-assisted exploit research: compare PoC prerequisites and platform/version claims with APTT evidence, identify missing validation, and distinguish references from reviewed or validated PoCs
- [ ] Let the LLM explain APTT-generated provisional CVSS scores and vectors without independently changing the score or evidence state
- [ ] Let the LLM help the analyst request Exploit PoC generation and explain the generated artifact and usage guide; PoC generation remains a APTT capability and must work without an LLM
- [ ] Let the LLM request and explain Exploit PoC generation under the same no-extra-gate rules as the native APTT workflow; require the single operator risk acknowledgement before Exploit PoC execution and keep Scope as advisory provenance.
- [ ] Keep command execution outside the LLM provider: APTT may propose commands, but must not silently execute model-generated commands or downloaded PoCs
- [ ] Enforce target scope, action categories, approval records, timeouts, and audit logging at any future execution boundary
- [ ] Ensure model output cannot change APTT applicability, confidence, or validation states without deterministic evidence and explicit analyst decisions
- [ ] Provide a fully functional no-LLM mode; provider outages or malformed model output must not affect core research
- [ ] Add mocked-provider tests for tool calling, malformed responses, timeouts, provider outages, context limits, and multi-turn feedback loops
- [ ] Document local deployment examples for Ollama, LM Studio, and Open WebUI without requiring cloud services

## Quality gates
- Every active task retains the Scope policy version and advisory match/mismatch metadata captured at queue and execution time; policy or DNS/redirect changes are visible in history and do not automatically block or cancel the Task.
- Unscoped mode is explicit and audited; it only disables Scope target allowlist matching and never represents a legal authorization decision.
- Scope changes preserve prior evidence, create immutable history, and force pending tasks to be revalidated.
- Scope/action context is Core-recorded and cannot be falsified by GUI state, CLI flags, API input, generated PoCs, or LLM output; it remains advisory and does not restrict operator-selected actions.
- ATT&CK-mapped indicator-removal and stealth workflows distinguish simulation, analysis, and explicitly approved controlled execution; evidence-altering actions are never silently run as cleanup, and APTT audit records remain external and tamper-evident.
- Adapters disclose whether low-observability controls are enforced, advisory, or unsupported; APTT never promises invisibility.
- Detection-validation results distinguish observed, not observed within tested coverage, inconclusive, and unavailable telemetry.
- Discovery supports multiple entry-point types without advance OS/technology knowledge; unknown is distinct from absent, not tested, and not applicable.
- Project, engagement, target, asset, and investigation-thread records have explicit ownership and stable identifiers; chat history is never the authoritative evidence/task/scope store.
- Horizontal movement and privilege transitions remain linked to the same engagement when authorized; a new engagement is created only for a distinct authorization/campaign boundary.
- Discovered assets carry confidence and provenance; relationships alone never alter an Engagement's technical Scope allowlist.
- Every parser/source adapter has fixture-based tests.
- Network source failures must not destroy parsed scan data.
- Applicability is never inferred from a banner alone.
- Follow-up commands must be generated by deterministic APTT Core logic, tied to a specific evidence gap and discovered target; no generic command dumps and no LLM dependency.
- An empty or no-open-ports scan must produce explicit coverage limitations and prioritized next-step guidance.
- Public PoC metadata is not described as a validated exploit.
- PoC outcome states distinguish diagnostic response, command execution, callback observed, session established, and responsive interactive shell; no state is inferred from a preceding state.
- Shell/C2 recommendations and PoC handoffs are evidence-driven, engagement-scoped, explicitly approved, auditable, and do not silently start listeners or execute follow-on actions.
- Diagnostic PoC success is recorded as evidence for the tested condition, not as proof of every exploit precondition or impact.
- Provisional CVSS scores include a versioned vector and rationale, disclose unknown metrics, and are not presented as official vendor/CNA scores.
- Every generated Exploit PoC is accompanied by a complete usage guide. Generation does not require an additional risk confirmation or Scope/permission gate. Before executing a generated Exploit PoC, show a clear risk warning and require the operator's explicit acknowledgement; this is the single risk confirmation for that execution. Generation is not represented as runtime validation. Scope metadata remains advisory during generation and execution.
- Initial access, privilege escalation, persistence assessment, post-exploitation, and lateral movement are separate evidence-backed stages; no stage is inferred from the previous one.
- Every confirmed access or privilege transition has its own Access Context and supporting evidence; a candidate path is never reported as a completed transition.
- Persistence assessment records validation coverage, observed detection, test artifacts, and cleanup status; absence of observed detection is not generalized beyond the tested coverage.
- Post-exploitation reports distinguish accessible resources, inspected evidence, and data actually collected; uninspected or inaccessible areas remain unknown.
- Lateral-movement paths are evidence-linked and scope-aware; a hypothesized path does not imply a successful pivot.
- Cleanup records distinguish assessment-created artifacts, attempted cleanup, verified cleanup, and residual artifacts.
- PoC generation does not silently execute generated or downloaded code.
- Reports remain readable and exportable without an LLM.
- GUI uses a consistent, accessible dark-first design system with solid surfaces and no gradients, glassmorphism, glow, or decorative visual effects; all major lifecycle workspaces are functional and connected to persistent Core state.
- No GUI navigation item is a misleading placeholder; unavailable capabilities are explicitly identified, and implemented pages expose loading, empty, error, partial, and advisory Scope-mismatch states.
- GUI and CLI remain consistent views of the same Core state; GUI-only business logic cannot alter scope, evidence, findings, task status, or validation results.
- LLM output is advisory; only APTT evidence and explicit analyst decisions can change technical finding states.
- Generated, downloaded, and operator-authored PoCs use the same execution path. Do not impose an additional restriction or approval solely because of PoC origin. Manual/Assisted/Automated describe operator-selected workflow behavior. The single risk acknowledgement before executing an Exploit PoC applies consistently to every origin; Scope metadata does not block execution.


## GUI Technology Decision — Tauri 2 + React + TypeScript (2026-12-06)

**Selected target architecture:** replace the current PySide6/Qt desktop presentation layer with a native desktop application built on **Tauri 2 (Rust host) + React + TypeScript**. Python remains the authoritative APTT Core implementation; this is a GUI technology change, not a Core rewrite. The existing PySide6 shell is a transitional implementation and must remain usable until the Tauri client reaches the agreed functional parity and migration acceptance criteria. Do not remove the existing GUI prematurely.

### Frontend and desktop stack
- Tauri 2 provides the native desktop shell, window lifecycle, OS integration, installer generation, and a least-privilege command/capability boundary. The bundled frontend runs locally in the platform WebView; the desktop app must not depend on a hosted website or remote JavaScript assets.
- React + TypeScript provide the application UI and typed client contracts. Use CSS variables/design tokens with Tailwind CSS for layout and styling; Motion for restrained transitions; Zustand for transient UI state; TanStack Query for asynchronous Core/API state; TanStack Table for data grids; xterm.js for managed terminal presentation; React Flow for attack-path and relationship graphs; and Lucide icons. These are preferred building blocks, not permission to introduce duplicated business logic in the frontend.
- Keep the approved graphite/charcoal design language and all existing GUI Design Specification requirements: no decorative cyan/turquoise/blue, gradients, glassmorphism, glow, or blur; neutral controls; semantic-only status colors; custom dialogs/menus/tables; accessible keyboard/focus behavior; monospace technical values. Sliver GUI remains an operational UX reference only. Do not copy its branding, assets, source code, GPL code, or product-specific command model.
- The frontend owns presentation, navigation, local view state, and user interaction. It must not implement vulnerability analysis, CWE/CVE reasoning, planning, policy decisions, task eligibility, or tool command generation.

### Python Core bridge and process model
- Python remains the canonical owner of domain models, deterministic Planner, CWE/CVE intelligence, evidence, persistence, task orchestration, policy enforcement, tool adapters, PoC lifecycle, and report generation. Do not port these capabilities to Rust or TypeScript.
- The desktop host starts and supervises the packaged Python Core runtime as a managed sidecar, performs protocol/version negotiation and health checks, forwards structured requests, streams task events/output, and handles graceful shutdown/restart. The preferred local bridge is a versioned, authenticated, schema-validated IPC channel (stdio JSON-RPC or an equivalent OS-local IPC transport); do not require a loopback HTTP listener for ordinary local GUI operation.
- Keep the existing versioned local API as an optional interface for external integrations and remote clients. It must not become a hidden prerequisite for the desktop application or CLI. GUI, CLI, API and Worker must call the same Core services and produce identical persisted outcomes.
- The desktop application must not connect directly to PostgreSQL. All persistence and policy-sensitive operations remain behind Python Core services. IPC requests are untrusted and must be validated at the Core boundary; Tauri capabilities must be narrowly scoped, and arbitrary shell execution must not be exposed to frontend JavaScript.
- Use the existing PostgreSQL-only runtime contract. The native desktop installer must provision, configure, start, monitor, migrate, back up, and recover the local PostgreSQL runtime and Worker automatically. A user must not have to install, configure, or manually operate Docker to use the standalone desktop app. Docker Compose remains supported for development, server/container deployment, and managed environments.
- Bundle or provision a compatible Python runtime and all required APTT Core dependencies. The installed application must launch without a separately installed Python interpreter, Node.js, Rust toolchain, browser, or manual terminal setup. Never use SQLite as a runtime fallback; the existing SQLite importer remains migration-only.

### Native distribution and lifecycle
- Windows: signed x64 installer (.msi and/or .exe) with upgrade/uninstall, shortcuts, managed local services, logs, and user-data preservation.
- Kali/Debian/Ubuntu: signed/repository-ready .deb package; evaluate AppImage as a secondary portable format. Detect supported desktop/WebView dependencies and provide actionable diagnostics.
- macOS: signed and notarized .app/.dmg for supported Apple Silicon and Intel targets, subject to runtime/tool compatibility.
- Provide clean install, first-run initialization, upgrade, rollback/recovery, uninstall-with-data-choice, backup/restore, crash recovery, and application/runtime version diagnostics. Updates must preserve project, engagement, PostgreSQL, credentials, and evidence data.
- The app must remain useful offline for local workflows after installation; network access is used only when a selected assessment workflow or configured external source requires it.

### Migration gates and acceptance
1. Freeze new feature work in the PySide6 presentation layer except critical fixes; continue developing shared Core services independently of GUI framework.
2. Build the Tauri shell and typed IPC/Core client; prove startup, health negotiation, event streaming, cancellation, graceful shutdown, and restart without starting the optional HTTP API.
3. Recreate the design system and application shell, then migrate workspace navigation, projects/engagements, Scope, assets, findings, tasks, Evidence, terminals, attack paths, and reports incrementally.
4. Maintain GUI/Core contract tests and visual/accessibility tests. For each migrated workflow, compare resulting database records and policy decisions against the existing PySide6 client and CLI.
5. Keep PySide6 available as a fallback until Tauri achieves feature parity for every currently implemented GUI workflow, passes Windows/Kali/macOS packaging and lifecycle tests, and preserves all user data. Remove PySide6 only after an explicit migration acceptance review.
6. Do not trigger GUI builds while they are disabled by the operator. GUI migration is not complete merely because the frontend compiles.

## GUI Design Specification

The complete mandatory target design, screen-by-screen workflow, result presentation, visual system, and acceptance criteria are maintained in [docs/gui-design-spec.md](gui-design-spec.md). Implementations and previews must follow this specification; it describes the target product and must not be presented as already implemented.

The GUI specification uses Open WebUI as the reference for the graphite visual language and [Sliver GUI](https://github.com/sliverarmory/sliver-gui) as a secondary reference for operational workspace patterns (dedicated session/interaction views, live status surfaces, contextual panels, terminal workflows, and command-palette navigation). These references guide different aspects of the design; APTT retains its own information hierarchy, neutral graphite palette, and product-specific workflows. The selected target desktop architecture is Tauri 2 + React + TypeScript; PySide6 is transitional only. Do not copy Sliver branding, colors, assets, implementation, or interaction constraints.

## Autonomous Desktop Deployment (APTT GUI)

The APTT GUI must be a fully usable, independently installable desktop application in **Local Autonomous Mode**. It must not be merely a thin window over a manually provisioned Docker/API stack. A separate **Remote Server Mode** remains available for shared and multi-user deployments. Both modes use the same deterministic Core, domain services, policy enforcement, and data model.

### Local Autonomous Mode

- [ ] Deliver one guided native installation experience per supported desktop platform (Windows x64, Kali Linux x64, Debian/Ubuntu x64, and macOS Apple Silicon/Intel where supported). The user must not need to clone the repository, create a Python environment, or manually assemble dependencies.
- [ ] On first launch, run an environment preflight and explain missing prerequisites in actionable language. Provide guided installation, initialization, upgrade, repair, and uninstall flows.
- [ ] Provision and manage the local PostgreSQL runtime as an application-managed component or a clearly guided bundled dependency. Start, stop, health-check, upgrade, back up, and recover it without requiring the user to operate Docker Compose or PostgreSQL administration manually.
- [ ] Initialize and migrate the local database automatically, preserve user data across application upgrades, and never silently reset or replace an existing workspace.
- [ ] Run the deterministic Core and local Worker in-process or as supervised local child services. GUI startup must start only the components required for Local Autonomous Mode and must manage their lifecycle, logs, health, crash recovery, graceful shutdown, and restart.
- [ ] Normal local GUI workflows must call shared Core services directly and must not require an HTTP listener. The optional local API may be started explicitly for integrations, automation, or other clients; its availability must not be a prerequisite for the GUI.
- [ ] Provide local workspace selection, creation, backup/restore, data-directory configuration, disk-space checks, and safe migration between application versions. Keep projects, engagements, credentials references, evidence, artifacts, and reports on the local machine by default.
- [ ] Work offline for all local functions that do not inherently require external intelligence, downloads, or target connectivity. Clearly identify features that need internet access and degrade gracefully when unavailable.
- [ ] Detect and manage external pentest tools independently from APTT itself. Show installation/version/capability status, offer supported installation guidance where practical, and never imply that a catalog entry means a tool is installed or executable.
- [ ] Package the Knowledge Base and required UI assets with the native application; KB search/read/validation must remain available offline without PostgreSQL, API, Docker, or LLM.
- [ ] Secure local secrets and credential references using platform-appropriate secure storage (Windows Credential Manager/DPAPI, macOS Keychain, Linux Secret Service or a documented secure fallback). Do not store plaintext credentials in ordinary configuration, logs, crash reports, or exports.
- [ ] Provide application-level diagnostics, structured logs with secret redaction, service status, support bundle generation with explicit review/redaction, and recovery guidance.
- [ ] Support clean installation, first launch, offline launch, upgrade, rollback/recovery, restart, uninstall/data-retention choices, and data integrity across supported platforms with automated tests.

### Remote Server Mode

- [ ] Allow the same native GUI to connect to a separately deployed APTT server through a versioned authenticated API profile.
- [ ] Store multiple named connection profiles with endpoint, TLS verification policy, authentication, server compatibility, timeout, and selected workspace/project context.
- [ ] Keep remote credentials in the platform secure store. Never connect the GUI directly to a remote PostgreSQL port.
- [ ] Make Local Autonomous Mode and Remote Server Mode explicit choices; switching modes must never silently copy, merge, or overwrite local and remote project data.
- [ ] Keep the GUI feature set and domain behavior consistent across local and remote modes, subject to server capabilities and user permissions.

### Acceptance criteria

- A clean supported desktop machine can install APTT, launch the GUI, create a local workspace and project, create an engagement, and use implemented Core workflows without the user manually installing or starting Docker, PostgreSQL, an API server, or a Worker.
- After the first installation, core local workflows continue to work with the network disconnected.
- Closing and reopening the GUI restores the local workspace and persisted state; a GUI crash does not corrupt the database or lose committed evidence/tasks.
- The GUI can also connect to a separately hosted APTT server without exposing or directly connecting to PostgreSQL.
- The same acceptance scenarios pass on Windows and Kali Linux before those platforms are declared supported; other platforms are added only after equivalent validation.

## Cross-platform deployment, PostgreSQL, and container architecture

This is a mandatory platform foundation and takes priority over adding further persistence-heavy features.

- [x] Replace SQLite as the application database with PostgreSQL as the only supported runtime database. The application rejects SQLite URLs and requires an explicit `APTT_DATABASE_URL`; existing SQLite files are left untouched until a verified one-time import is completed.
- [x] Introduce SQLAlchemy 2.1.9 as the database access layer, Alembic 1.20.1 as the schema migration system, and Psycopg 3.3.9 as the PostgreSQL driver. Use explicit transactions, connection pooling, constraints, indexes, and PostgreSQL-native JSONB types. Keep compatible version ranges within these current release lines and validate updates in CI.
- [x] Define a single configuration contract based on `APTT_DATABASE_URL`; reject non-PostgreSQL URLs and fail with an actionable error if the URL is missing or invalid. API startup verifies PostgreSQL connectivity and the Alembic schema; CLI storage operations validate connectivity on first use.
- [x] Add the initial versioned, reversible Alembic baseline for all currently persistent Project, Engagement, report, and recommendation entities.
- [x] Add a one-time SQLite-to-PostgreSQL importer that reads the source in read-only mode, refuses to merge into non-empty target tables, writes all recognized records transactionally, and preserves report IDs.
- [ ] Add supported upgrade revisions as the persistent model evolves and validate the importer against representative historical databases; SQLite remains migration-only, never a runtime backend.
- [ ] Make PostgreSQL the source of truth shared by GUI, CLI, API, and workers. All clients must observe the same Projects, Engagements, tasks, findings, evidence, PoCs, reports, and audit history.
- [x] Document PostgreSQL backup/restore operations for the Compose deployment.
- [x] Add Docker Compose services for PostgreSQL, the migration job, API, and headless CLI, with persistent storage, health checks, and loopback-only host API publishing.
- [x] Add the PostgreSQL-backed asynchronous background Worker for the initial bounded Nmap task path, including leases, cancellation, Scope revalidation, and immutable artifacts.
- [ ] Add automated backup/restore and recovery procedures beyond the currently documented manual PostgreSQL operations.
- [x] Provide a Compose CLI profile for headless CLI execution against the same PostgreSQL instance.
- [ ] Add dedicated Compose development/test profiles and complete shared Core service orchestration.
- [ ] Ship native GUI and CLI distributions for Windows x64, Kali Linux x64, mainstream Debian/Ubuntu x64, and macOS (Apple Silicon and Intel where supported). The GUI must satisfy the Autonomous Desktop Deployment requirements above: Local Autonomous Mode is a first-class, self-managed desktop experience; Remote Server Mode is an additional option. Maintain one shared target GUI codebase (Tauri 2 + React + TypeScript) and one Python Core/CLI codebase; PySide6 remains a transitional fallback until migration acceptance. Packaging and local service supervision are platform-specific.
- [ ] Provide container images for server/API, worker, and CLI. GUI remains a native desktop application for reliable cross-platform window-system integration; do not claim that a headless container itself provides a portable desktop GUI.
- [ ] Define a stable remote connection profile for GUI/CLI: API URL, TLS policy, authentication, user/project authorization, timeout, and server compatibility. In a shared/containerized deployment, GUI and CLI connect to the authenticated API; neither client connects directly to the remote PostgreSQL port. Never expose PostgreSQL directly to untrusted networks. For a local single-user deployment, the Core may connect directly to a local PostgreSQL instance.
- [x] Add PostgreSQL integration tests to CI using a real PostgreSQL 19.0 service/container. SQLite-based unit-test substitutes are not acceptable for database correctness or migration coverage.
- [ ] Test fresh database bootstrap, upgrade from every supported schema revision, interrupted migration recovery, concurrent writes, transaction rollback, uniqueness/foreign-key constraints, restart persistence, backup/restore, and multi-client consistency.
- [ ] Add a deployment compatibility matrix for Windows, Kali Linux, Docker Engine, and Docker Compose; test clean installation, upgrade, restart, and data retention.
- [ ] Complete installation, configuration, troubleshooting, backup, and developer documentation. README and environment templates now describe PostgreSQL only; SQLite runtime instructions/defaults have been removed.

## Fuzzing, property-based testing, and robustness gates

Fuzzing is a required quality discipline, not an optional future enhancement and not a replacement for ordinary unit/integration tests.

- [ ] Add Hypothesis property-based tests for parsers, normalizers, recommendation identity/deduplication, CVE/CWE input handling, configuration validation, API schemas, state transitions, and database serialization.
- [ ] Add coverage-guided fuzz targets using Atheris for untrusted input boundaries: XML/JSON/HTML scanner imports, banner/service fingerprints, URLs and host/port parsing, CVE/CPE/version strings, and report deserialization.
- [ ] Seed fuzz corpora with sanitized real-world fixtures plus minimal valid and malformed examples; never include secrets, live credentials, or customer artifacts.
- [ ] Enforce input-size, nesting-depth, collection-count, timeout, and memory bounds. Fuzz tests must verify bounded failure and must not hang or exhaust the test runner.
- [ ] Add regression fixtures for every discovered crash, parser differential, uncaught exception, pathological runtime, or invariant violation.
- [ ] Run deterministic Hypothesis suites on every pull request with reproducible profiles and stored failing examples.
- [ ] Run bounded Atheris smoke fuzzing in CI on Linux for every pull request; run longer scheduled fuzz campaigns and preserve crash artifacts for triage.
- [ ] Add fuzzing for API request bodies and task/recommendation state transitions, including invalid transition sequences and cross-engagement identifiers.
- [ ] Add PostgreSQL-backed property tests for transaction atomicity, uniqueness, concurrent duplicate creation, isolation between engagements, and migration invariants.
- [ ] Track fuzz coverage and corpus growth separately from line coverage. Do not treat 100% line coverage as evidence that parsers and state machines are robust.
- [ ] Keep ordinary regression/unit/integration tests, static analysis, dependency scanning, and fuzzing as independent CI gates.

## Platform implementation order

1. PostgreSQL persistence layer and migrations; remove SQLite from runtime configuration.
2. Docker Compose server/worker/PostgreSQL stack and container health/recovery behavior.
3. PostgreSQL integration CI and Hypothesis/Atheris fuzzing gates.
4. Persistent Task Manager and event-driven orchestration on the new database layer.
5. Integrate the Tool Capability Registry into deterministic planning.
6. Continue the remaining M7 and M0–M6 implementation in dependency-aware order.
7. Autonomous native GUI deployment on Windows/Kali, followed by Debian/Ubuntu and macOS; implement managed local PostgreSQL/Core/Worker lifecycle, offline local workspaces, secure local storage, and optional remote API profiles.
8. Optional local LLM integration only after the standalone platform and autonomous desktop experience are complete.


## Project Knowledge Base (KB) — GUI, CLI, and deterministic Core integration

APTT must ship with a first-party, offline-readable cybersecurity knowledge base. It uses the supplied knowledge-base/ taxonomy as the canonical structure and is adapted from the local-LLM pentest reference library, but its content, examples, workflows, and cross-links are written for APTT's domain model and operating principles. The KB is a first-class product subsystem, not an LLM prompt bundle and not a replacement for the deterministic Core.

### Product requirements

- [ ] Add a dedicated **Knowledge Base** block to the GUI sidebar, visually separated from engagement workspaces and operational pages. It must remain available regardless of the currently selected Project or Engagement; reading/searching KB material must not mutate assessment state.
- [ ] Build a Knowledge Base workspace with category tree, article list, full-text search, article reader, breadcrumbs, tags, related articles, source references, version/review metadata, and navigation history. Support keyboard navigation, large documents, empty/error states, and compact-screen scrolling.
- [ ] Add matching CLI commands backed by the same KB service: aptt kb categories, aptt kb search, aptt kb show, aptt kb sources, aptt kb validate, and aptt kb rebuild-index. Exact syntax may evolve with the CLI command contract, but GUI and CLI must use identical search/index/content logic.
- [ ] KB browsing and search must work offline and without PostgreSQL, API listener, Docker, external network access, or LLM. The versioned Markdown corpus is the source of truth; derived search indexes are rebuildable caches.
- [ ] Package the default corpus with native distributions and container images. Resolve paths correctly in source checkout, editable install, wheel, Windows, Kali/Debian/Ubuntu, and macOS. Support an explicitly configured external KB directory without silently overwriting user content.
- [ ] Keep vendor/project default material, user-authored extensions, and imported third-party packs in separate namespaces. Updates to the shipped corpus must never delete or silently overwrite user-authored files. Define deterministic precedence and conflict reporting.
- [ ] Use a stable document ID independent of file path; maintain category, title, aliases, tags, domain, tool, platform, privilege/context, prerequisites, risk/impact, evidence expectations, related documents, source references, version applicability, created/updated/reviewed dates, and content status in front matter or a validated metadata sidecar.
- [ ] Every factual technical article must distinguish verified facts, version-specific behavior, operational recommendations, examples, and unresolved/assumed details. Never invent tool flags, product behavior, CVE applicability, commands, source URLs, or standards requirements.
- [ ] Each article must include authoritative sources with title, publisher, URL, source type, publication/update date when known, access/review date, and reliability rationale. Prefer primary vendor documentation, standards bodies, official project documentation, and original advisories; secondary research is contextual, not a substitute for primary evidence.
- [ ] Add source freshness and review policy. Flag stale/version-sensitive articles; never silently present old commands or deprecated behavior as current. Preserve historical notes with explicit version boundaries.
- [ ] Validate Markdown/front matter, unique IDs, taxonomy paths, links, tags, aliases, required metadata, source URLs, and index coverage in CI. Broken links, duplicate IDs, missing sources, or malformed metadata must fail validation or be reported with an explicit severity.
- [ ] Provide full-text and metadata search with deterministic ranking, filters by domain/tool/platform/topic, exact identifier lookup (CVE/CWE/CAPEC/ATT&CK), and related-document traversal. Search results must expose matched snippets and article paths/IDs.
- [ ] Add import/export for Markdown packs with manifest, checksums, version compatibility, and safe path handling. Reject path traversal, symlinks escaping the import root, oversized archives, duplicate IDs, and untrusted executable content.
- [ ] Add KB coverage dashboard/report: populated articles, planned/missing topics, stale sources, broken references, duplicate/conflicting content, and coverage by taxonomy/domain/tool.
- [ ] Add tests for source-checkout and installed-resource resolution, offline operation, search determinism, Unicode/Russian text, exact identifiers, metadata filters, malformed front matter, broken links, path traversal, archive limits, update conflicts, and GUI layout/scroll behavior at supported screen sizes.

### Core and assessment-planner integration

- [ ] Extend the deterministic Core to map evidence gaps, assets, technologies, services, findings, CVE/CWE hypotheses, access contexts, and workflow stages to relevant KB documents. Recommendations should include stable KB document IDs and links to the exact guidance used.
- [ ] Use KB material as structured analyst guidance for the deterministic Follow-up Planner: prerequisites, required evidence, safe/appropriate test profiles, expected outputs, interpretation rules, false-positive conditions, and cleanup. The planner—not the KB text and not an LLM—selects and constructs the next concrete command/task from current evidence and registered adapter capabilities.
- [ ] Keep KB guidance and execution policy separate. An article cannot grant Scope permission, authorize an action, bypass impact limits/approvals, mark a finding confirmed, or make a catalog-only tool executable.
- [ ] Distinguish operator-run command guidance from executable APTT profiles. A KB command example is never treated as an executable adapter merely because it appears in an article. Any generated task must pass normal target binding, Scope/action checks, approvals, audit, and adapter validation.
- [ ] Link findings and vulnerability research to CVE/CWE/CVSS, CPE/version analysis, CISA KEV, MITRE ATT&CK/CAPEC/D3FEND, OWASP, vendor advisories, and relevant tool/domain articles without conflating taxonomies or treating a reference as proof of exploitability.
- [ ] Preserve the KB article ID/version/hash used when a recommendation, finding analysis, task preview, or report cites guidance, so later KB updates do not rewrite historical assessment reasoning.
- [ ] LLM remains an optional later consumer of KB retrieval. No KB search, command generation, evidence interpretation, workflow selection, or CLI/GUI function may depend on an LLM.

### Canonical taxonomy and initial content coverage

The supplied taxonomy is the required top-level taxonomy. Keep its folder names stable unless a versioned migration explicitly changes them:

- 00-KB-Core: command generation, evidence collection, KB index, search protocol, source reliability, tool-output interpretation, troubleshooting.
- Blue-Team: EDR, incident response, SIEM, Sysmon, Windows Event Logs.
- Cloud-Security: AWS, Azure, cloud pentesting, GCP, IAM.
- CVE, CVSS, CWE.
- DevSecOps: CI/CD, container security, DAST, SAST, SCA, supply-chain security.
- Endpoint-Security: Active Directory, endpoint hardening, Linux/Windows workstations, local misconfigurations, privilege escalation.
- Frameworks: ASP.NET, Django (Documentation, REST Framework, Security), Express, FastAPI, Flask, Node.js, Spring.
- Hardware-IoT-Security: embedded Linux, firmware analysis, hardware testing, IoT, UART/JTAG.
- Identity-Access-Security: Active Directory, authentication, Kerberos, LDAP, privilege escalation.
- Infrastructure-Security: Active Directory, Cloud, Docker, Kubernetes, Linux, Windows.
- Malware-Analysis: C2 frameworks, dynamic/static analysis, PE files, reverse engineering.
- Methodologies: penetration testing, reporting, secure code review, security auditing, threat modeling.
- MITRE: ATT&CK, CAPEC, D3FEND.
- Mobile-Security: Android, APK/IPA analysis, iOS, mobile application testing, OWASP MAS.
- Network-Pentesting: ARP spoofing, DHCP/DNS attacks, MITM, discovery, segmentation, sniffing, VLAN security.
- Network-Security: DNS, firewalls, HTTP/HTTPS, TCP/IP, TLS/SSL, VPN.
- OWASP: API Security, ASVS, Cheat Sheet Series, Mobile Top 10, Testing Guide, Top 10, WSTG.
- Programming: C, C++, C#, Java, JavaScript, PHP, Python, TypeScript.
- Security-Operations: detection engineering, EDR, incident response, SIEM, threat hunting.
- Tools: Aircrack-ng, BloodHound, Burp Suite, crackmapexec, Enum4linux-ng, FFUF, Hashcat, Impacket, LinPEAS, Metasploit, NetExec, Nikto, Nmap, Nuclei, OpenSSL, OWASP ZAP, Responder, Sliver, SQLmap, testssl, WinPEAS, Wireshark. Preserve the supplied multi-file chapter plans for Burp Suite, FFUF, Metasploit, Nikto, Nmap, Nuclei, and SQLmap.
- Vulnerabilities: authentication, authorization, CSRF, file upload, IDOR/BOLA, path traversal, session management, SQL injection, SSRF, SSTI, XSS, XXE.
- Vulnerability-Research: CISA KEV, CPE matching, CVE research, exploit research, false positives, PoC validation, version analysis.
- Wireless-Security: Bluetooth/BLE, NFC/RFID, Wi-Fi (rogue AP, wireless auditing, WPA2/WPA3, WPS), wireless protocols.

The supplied tree is the minimum taxonomy, not a claim that every article already exists. Populate it in reviewable domain/tool batches, with real content and primary sources; do not mark a category complete because an empty directory or placeholder index exists. Every tool chapter must cover installation/configuration, target/input definition, core operation, relevant advanced options, output interpretation, evidence capture, APTT import/adapter status, safe operational constraints, and troubleshooting where applicable.

### Delivery sequence

1. [ ] Create the complete taxonomy and metadata/content conventions; write and validate the seven 00-KB-Core documents first.
2. [ ] Populate the core pentest lifecycle, evidence, vulnerability research, CVE/CWE/CVSS, source reliability, and APTT-specific integration guidance.
3. [ ] Complete the explicitly enumerated tool chapter sets (Burp Suite, FFUF, Metasploit, Nikto, Nmap, Nuclei, SQLmap), then remaining tool references.
4. [ ] Populate the framework, network, endpoint/identity, cloud, mobile, wireless, IoT, DevSecOps, malware, Blue Team/SecOps, OWASP, MITRE, and vulnerability topic families in reviewable batches.
5. [ ] Implement the shared KB service, deterministic index/search, validation, packaging, and offline behavior.
6. [ ] Integrate CLI commands and tests; then add the dedicated GUI sidebar block/workspace and responsive GUI tests.
7. [ ] Connect KB references to Core evidence-gap analysis and follow-up recommendations, preserving article version/hash provenance.
8. [ ] Add corpus coverage/review reporting, import/export, update safety, and maintenance workflow.
9. [ ] Only after the standalone KB and APTT platform are complete may optional LLM retrieval integration be considered.


### Automatic CWE hypothesis materialization

- Engagement-linked scanner report imports now create persistent CWE hypothesis proposals for explicit scanner CWE identifiers and supported deterministic finding-text indicators.
- Each proposal is linked to its canonical engagement finding and carries a source report/finding reference, mapping source, rationale, missing evidence, and focused validation guidance where available.
- Automatically materialized proposals always start as `low` confidence and `proposed`; they do not change Finding status and are deduplicated across repeated report imports.
- Explicit scanner CWE classification takes precedence over a duplicate wording-derived mapping for the same finding/CWE pair. Unknown explicit CWE identifiers are retained without inventing an official CWE title.
- This remains an initial scanner-import bridge, not full CWE Intelligence. Evidence references currently identify the normalized report/finding record and are not yet resolved to immutable raw scanner artifacts or validated task Evidence. Catalog synchronization, component/version-aware discovery, source-code/configuration/protocol analysis, alternative explanations, and broader multi-domain reasoning remain open.


> **Implementation progress (2026-12-05, CWE evidence integrity):** Validated CWE hypotheses now require every evidence reference to resolve using `task-artifact:<task_id>:<artifact_id>` to an immutable task artifact belonging to the same Engagement. Storage rechecks the artifact's SHA-256 digest and byte length before accepting validation; report/finding provenance pointers and arbitrary identifiers remain usable as proposal provenance but cannot validate a hypothesis. The linked Finding lifecycle remains independent. Broader Evidence entity types, catalog synchronization, and component-aware/multi-domain CWE discovery remain open.


> **Implementation progress (2026-12-05, expanded deterministic CWE triage):** The scanner-text hypothesis rules now cover additional weakness families: OS command injection (CWE-78), SSTI (CWE-1336), XXE (CWE-611), unrestricted file upload (CWE-434), open redirect (CWE-601), session fixation/expiration (CWE-384/CWE-613), sensitive information exposure/error disclosure (CWE-200/CWE-209), missing authentication for critical functions (CWE-306), hard-coded credentials, plaintext password storage, and insufficiently protected credentials (CWE-798/CWE-256/CWE-522), and permissive cross-domain security policies with untrusted domains (CWE-942). Where a reviewed topic article exists, rules link it; otherwise they link the general CWE mapping article rather than inventing a topic. All text-derived candidates remain low-confidence, provenance-bearing hypotheses with candidate-specific evidence gaps and validation guidance. This is still scanner-text triage: source-code/configuration parsing, protocol- and component-aware inference, taxonomy synchronization, and broader cross-domain reasoning remain open.

> **CWE mapping correction (2026-12-05):** CWE-942 is reserved for permissive cross-domain security policies that include untrusted domains (for example, relevant CSP or legacy cross-domain policy mechanisms); it is not inferred from generic CORS headers. A regression test prevents wildcard CORS wording alone from producing CWE-942.

> **Implementation progress (2026-12-05, structured CWE component context):** Persistent CWE hypotheses now retain structured component context when scanner findings supply explicit package/component name, installed version, ecosystem, PURL, CPE, or artifact/location fields. PURL parsing can fill missing name/ecosystem/version fields. The initial extraction path covers existing Trivy/Grype package metadata and parser-provided locations. This context does not increase confidence or establish CWE/CVE applicability. Component-to-service correlation, version-range applicability, source-code/configuration/protocol analysis, taxonomy synchronization, alternative explanations, and broad multi-domain discovery remain open.


> **Implementation progress (2026-12-05, Planner consumption of CWE state):** The deterministic follow-up Planner now consumes persisted engagement-scoped CWE hypotheses for matching host findings. It carries their CWE IDs, status, confidence, mapping source, component context, missing-evidence items, and validation guidance into host-level recommendations. Persisted state is matched by canonical finding identity and does not have its confidence or lifecycle status silently upgraded. The Planner remains deterministic and does not delegate command selection to the optional LLM. This first integration enriches host follow-up context; domain-specific command generation from each CWE evidence gap remains open.


> **Implementation progress (2026-12-05, SARIF source-code provenance):** SARIF ingestion now retains rule-level and result-level security tags, rule descriptions and security-severity metadata, exact physical source coordinates (URI, line/column range), bounded source snippets, related locations, and SARIF fingerprints. CWE/CVE identifiers are extracted from rule metadata as well as result text. The canonical finding location remains the artifact URI for identity compatibility; precise code coordinates live in structured SARIF provenance. This enables better SAST evidence association but does not constitute semantic source-code analysis or confirm a CWE hypothesis. Cross-run fingerprint correlation, code-flow analysis, source artifact retrieval, and rule-specific CWE reasoning remain planned.


> **Implementation note:** The following source-analysis entries document an optional first-party context/enrichment helper already present in the repository. They are historical implementation notes, not a requirement to build a full SAST engine; the scanner-first strategy above is authoritative. Further expansion into general-purpose or whole-program SAST is out of scope.

> **Implementation progress (2026-12-05, first-party source/configuration analysis):** APTT now has deterministic, non-executing Python AST analysis and a standard \`source_code\` import format. Initial candidate rules cover shell execution, dynamic eval/exec, unsafe pickle/YAML deserialization, XML parser use requiring entity-resolution review, literal credential assignments, Django DEBUG=True, and wildcard ALLOWED_HOSTS (CWE-16 configuration misconfiguration). A line-oriented configuration analyzer handles common dotenv/INI/config assignments for credential-like values, debug mode, and wildcard allowed-hosts. Findings include CWE IDs, file/line/column provenance, low confidence, proposed status, and validation guidance; secret values are redacted. This is indicator-based triage only—not semantic taint/dataflow analysis, complete framework analysis, or confirmation. Interprocedural/dataflow reasoning, Django route/authentication analysis, broader formats, component-to-service correlation, and alternative explanations remain open.


> **Implementation progress (2026-12-05, initial Python data-flow and Django configuration checks):** The source analyzer now performs a conservative intraprocedural request-input trace through local assignments into selected shell, dynamic-evaluation, SQL execution, and redirect sinks. It also identifies Django-oriented review indicators for csrf_exempt and insecure cookie Secure settings, alongside DEBUG/ALLOWED_HOSTS and existing deserialization/XML/credential indicators. Parameterized SQL calls with a separate parameter argument are excluded by regression tests. This is not whole-program taint analysis: interprocedural flows, alias/import resolution, framework route/authentication semantics, sanitizer modeling, branch/path sensitivity, and complete configuration parsing remain open. All candidates remain low-confidence and proposed.


> **Implementation progress (2026-12-05, bounded interprocedural Python data flow):** Source analysis now builds conservative same-module summaries for simple positional function arguments and return values, iterating summaries to a bounded fixed point before emitting sink findings. Regression coverage exercises request-derived values passed into helper-function parameters and values returned from helper functions into caller-side shell sinks. This is not whole-program analysis: cross-module calls, robust symbol/alias resolution, keyword-argument binding, recursion precision, path-sensitive control flow, sanitizer semantics, and Django route/permission/ORM modeling remain open. Findings remain low-confidence proposals.


> **Implementation progress (2026-12-05, Python argument binding):** Bounded same-module summaries now map tainted positional, positional-only, regular keyword, and keyword-only arguments to declared function parameters. Regression tests cover keyword-only and positional-only helper sinks. This improves simple local call binding only; `*args`/`**kwargs` expansion, decorators/wrappers, nested-scope identity, import aliases, cross-module resolution, path sensitivity, and sanitizer semantics remain unsupported. The analyzer remains non-executing and findings remain low-confidence proposals.


> **Implementation progress (2026-12-05, Python import alias resolution):** Source analysis now resolves direct `import ... as ...` and `from ... import ... as ...` aliases to canonical names before evaluating known source/sink rules. This supports common aliases for subprocess, OS command functions, Django redirects, deserialization helpers, and XML/YAML APIs without importing or executing assessed code. Dynamic imports, reassignment-based callable aliases, wildcard import resolution, package re-exports, and cross-module symbol resolution remain unsupported.


## 2026-12-05 Python import-alias propagation correction

- Applied the AST-derived direct-import alias map to the expression visitor as well as request-source checks, interprocedural call summaries, and top-level deserialization checks. This closes a propagation gap where aliased callables could be canonicalized in one pass but missed when recording tainted call arguments or recognizing sinks.
- Added regression coverage for aliased `subprocess.run` flowing through a same-module helper and an aliased Django redirect receiving a locally assigned request-derived destination.
- Fixed the Ruff E501 violation in the `csrf_exempt` decorator check without changing its candidate semantics.
- Direct imports only remain supported; reassignment-based aliases, wildcard imports, re-exports, nested-scope identity, and cross-module dataflow remain limitations. Findings remain low-confidence proposals.


## 2026-12-05 Django URL routing context foundation

- Added non-executing AST extraction of literal urlpatterns assignments and additions.
- Resolve path() and re_path() entries that directly reference function-based views or class-based views through as_view().
- Flatten statically declared inline include([...]) patterns while preserving route prefixes. String/module includes are retained as unresolved prefixes rather than guessed or imported.
- Attach route patterns and the resolved view symbol to applicable source findings as provenance metadata. Extend CSRF review detection to class-based views decorated with method_decorator(csrf_exempt, name="dispatch").
- Regression tests cover function-based route mapping, class-based as_view() mapping, and nested inline includes.
- This is a same-file routing foundation, not complete Django URL resolution. Imported URLconfs/views, dynamic route expressions, string-based include expansion, DRF routers/ViewSets, namespace/app_name resolution, and cross-module route-to-view linking remain open. No target code is imported or executed; route context does not validate reachability or exploitability.


## 2026-12-05 Django routing context hardening

- Route extraction now canonicalizes imported aliases for path/re_path/include and view references.
- Resolve URL pattern variables assigned in the same module, allowing common include(patterns_variable) structures to be flattened safely.
- Propagate class-based view route context to findings inside class methods, not only findings attached to the class declaration.
- Added regression coverage for variable-backed nested includes, aliased route helpers, and method-level CSRF findings.
- Still limited to statically assigned same-module patterns and view definitions; imported modules, dynamic mutation, DRF routers/ViewSets and deployment reachability remain unresolved.


## 2026-12-05 Django authentication and authorization context

- Static route-mapped findings now retain recognized Django authentication decorators (login_required), authorization decorators (permission_required and user_passes_test), and class-based view mixins (LoginRequiredMixin, PermissionRequiredMixin, UserPassesTestMixin).
- Import aliases and method-level decorators are normalized using the existing AST alias and route context logic. No assessed application code is imported or executed.
- This is contextual metadata, not a vulnerability verdict: a recognized decorator/mixin does not prove effective enforcement, and absence of one does not prove missing authorization. Object-level authorization, queryset scoping, DRF permission/authentication declarations, custom decorators/mixins, and cross-module resolution remain open.
- Added regression tests for function-view decorators and class-based view mixins.


## 2026-12-05 Django REST Framework security context

- Added static extraction of route-mapped APIView/ViewSet class attributes `permission_classes` and `authentication_classes`.
- Extracts `@action`-level permission/authentication overrides for ViewSet methods, preserving them separately from class defaults.
- Names are canonicalized through the existing direct-import alias map. Analysis remains AST-only and does not import or execute the assessed application.
- Added regression tests for APIView class-level declarations and ViewSet action-level permission overrides.
- This is contextual metadata, not proof that permissions execute, are correctly configured, or enforce object-level access. Router-generated routes, inherited/dynamic declarations, settings defaults, custom permission internals, cross-module resolution, and route-to-action mapping beyond explicit as_view() remain open. No CWE-862/CWE-863 finding is inferred from absence of recognized declarations.


## 2026-12-05 Django object-access context foundation

- Route-mapped Django views now retain static indicators for queryset `filter()/exclude()` calls, object lookup calls such as `get()`, and common ownership-related keyword fields (`user`, `owner`, `created_by`, `account`, `tenant`, `organization`).
- Context is collected from the routed view definition, including class-based view methods, and attached to existing findings as `django_object_access_context`.
- Added regression coverage for a class-based view with an owner-filtered queryset and a direct object lookup.
- This is not IDOR detection and does not infer CWE-639 from a lookup or infer safety from an ownership-looking filter. Same-method, single-assignment queryset aliases and common queryset method chains are now followed conservatively. It does not yet resolve positional lookup values, cross-method/reassigned/dynamic queryset aliases, related-object ownership, nested serializers, manager/queryset overrides, cross-module model behavior, or compare the authenticated principal with the requested object owner.



### Django object-lookup precision (in progress)

- Distinguish recognized Django ORM object retrieval from unrelated `.get()` calls before using lookup context in CWE-639 reasoning.
- Current static indicators cover ORM manager/default-manager `.get()`, `get_queryset().get()`, `get_object_or_404()`, and generic-view `get_object()`; they preserve canonical call names and avoid classifying ordinary mapping/request-data lookups as object retrieval.
- Next: trace identifier sources and queryset aliases/chains, connect object retrieval to DRF serializer and permission context, and compare the requested object with the authenticated principal only when the source provides sufficient evidence. A lookup alone or an ownership-looking filter must never be treated as proof of IDOR or proof of safety.


## Django object-access analysis — current implementation slice (2026-12-06)

The non-executing Python AST analyzer now retains route-mapped Django/DRF context for queryset filters, recognized object lookups and identifier fields, common ownership-related filter fields, and safe ownership expression paths (simple names/attributes only). DRF metadata includes statically declared lookup_field, lookup_url_kwarg, serializer_class, and @action(detail=True) names. Same-method single-assignment queryset aliases and common queryset chains are followed conservatively.

This metadata supports later CWE-639 hypothesis generation; it is not an IDOR verdict and does not prove authorization. The analyzer still needs to inspect custom get_object()/get_queryset() semantics, bind the ownership expression to the authenticated principal and exact retrieved object, resolve serializer relation graphs and object-level permission implementations, and model cross-method/cross-module/dynamic behavior. Do not mark CWE-639 or Django Security Intelligence complete.


- DRF ViewSet action metadata is now recorded per method in drf_action_context, including literal detail, HTTP methods, URL naming, and action-level serializer/permission/authentication overrides. This is static context only; router resolution and runtime enforcement remain open.


### CWE-639 static analysis progress (2026-12-06)


Current source-analysis implementation also emits a method/action-specific `drf_object_access_chain` correlating same-file route parameters, object lookup expressions, effective static action/class serializer declarations, writable/read-only relation fields, and permission-class resolution. It reports evidence gaps rather than a vulnerability verdict. This is partial static coverage; cross-module/inherited/dynamic resolution, router-generated routes, broader identifier dataflow, and runtime authorization proof remain acceptance gaps for CWE-639.


### CWE-639 coverage across Whitebox, Blackbox, and Hybrid assessments (2026-12-06)

CWE-639 is not considered implemented by source analysis alone. Its acceptance scope is framework-independent at the finding/intelligence layer and has three complementary discovery paths:

- **Whitebox:** source/configuration analysis traces attacker-controlled object identifiers from route parameters, query strings, request bodies, headers, and other supported input sources through lookup, queryset, serializer/relation, mutation, and authorization logic. Framework-specific analyzers (initially Django/DRF) may contribute richer semantic evidence, but an absent recognized decorator or permission method is never sufficient proof of a vulnerability.
- **Blackbox:** dynamic testing of a running web application or API without source-code access. It discovers or imports endpoints and object identifiers, models available test identities/roles and known object ownership where supplied, and compares controlled requests across identities. Coverage includes read, create/link, update, delete, bulk operations, nested resources, query/body identifiers, alternate HTTP methods, and tenant boundaries where the application exposes those operations. It must not depend on Django/DRF conventions.
- **Hybrid:** correlates Blackbox observations with Whitebox source evidence when both are available, preserving separate provenance and confidence for each channel. Runtime behavior can confirm or contradict a static hypothesis; neither channel silently overwrites the other's evidence.

All three paths feed the existing CWE Intelligence lifecycle through immutable, engagement-bound evidence references. A successful HTTP status, response-body difference, guessed identifier, or missing visible permission declaration alone is not confirmation. A confirmed authorization bypass requires reproducible evidence that an identity lacking the relevant permission accessed or changed a protected object, with the tested identity, object relationship/ownership basis, request, response, and observed side effect recorded. If identities, ownership ground truth, or safe test objects are unavailable, record coverage gaps/needs-evidence rather than a negative result or confirmed finding.

CWE-639 must remain distinct from CWE-862 (missing authorization) and CWE-863 (incorrect authorization), while allowing one underlying defect to reference multiple CWE hypotheses only when independently supported. Blackbox testing must obey the same engagement scope, operating mode, impact limits, approvals, audit, cancellation, and evidence provenance as other tool-driven tasks; this requirement does not introduce a separate legal-consent gate.

**Current status:** this is an acceptance requirement, not an implemented Blackbox scanner. Current Django/DRF work is partial same-file Whitebox context correlation. Remaining implementation includes a framework-neutral endpoint/object-access test model, identity-pair test orchestration, safe state-change verification/rollback strategy, evidence normalization into CWE Intelligence, Hybrid correlation, and end-to-end regression fixtures for secure and vulnerable cases.

## SBOM-declared dependency graph persistence

The Engagement asset graph now receives depends_on relationships from explicit dependency references in imported CycloneDX and SPDX component records. The storage layer resolves source and target references only against components present in the same imported report, persists the edge with report provenance and the original SBOM reference values, and skips unresolved or self-referential links. Dependency edges are not runtime deployment attribution: they do not prove that a component is installed on a host, included in a particular OCI image, loaded by a process, or reachable in an attack path.

**Current status:** explicit SBOM dependency edges, first-class SBOM document identity, integrity-checked raw artifact retrieval, exact OCI manifest correlation, and Docker image/container inventory ingestion are implemented. The storage layer now recomputes SBOM-to-running-container component attribution when any of the three evidence types arrives, verifies persisted source/normalized artifact integrity, and appends idempotent engagement-scoped `runs_component` relationships. Remaining work is to connect these verified runtime relationships to Attack Graph and Planner and to extend runtime attribution beyond the currently supported Docker inventory chain. No PURL/name/version-only host or image association is permitted.

## SBOM document identity and subject binding

The CycloneDX/SPDX ingestion path now retains document-level identity separately from package/component inventory. CycloneDX metadata includes specification version, BOM reference/serial number, BOM version, metadata timestamp, tool creators, and the declared metadata component subject reference. SPDX metadata includes specification version, document SPDX identifier, unique document namespace, document name, creation timestamp, creators, and package subjects declared by document-level `DESCRIBES` relationships.

The metadata is carried through direct analysis and Worker-generated ResearchReports and survives report JSON persistence/serialization. Subject references remain format-native identifiers; they are not silently converted into image/host relationships. Exact OCI digest correlation and raw SBOM artifact retention remain separate follow-up work. No package-name, PURL, version, or document-name heuristic is used to infer an OCI image identity.

## Immutable raw SBOM evidence

Original CycloneDX/SPDX source bytes are retained separately from normalized reports. SBOM content is content-addressed by SHA-256 and deduplicated across report references; each report keeps its own source name and parsed document metadata. Retrieval verifies byte length and SHA-256 before returning the original bytes. The report API exposes the original artifact through `GET /v1/reports/{report_id}/sbom`. Transient source text is excluded from report JSON serialization.

## Exact SBOM-to-OCI image correlation
SBOM document metadata may declare an image digest through explicit CycloneDX properties (`org.opencontainers.image.digest`, `oci.image.digest`, `docker.image.digest`, `container.image.digest`, `image.digest`) or an SPDX subject package external reference with an explicit image-digest reference type. Mutable tags, package PURLs, package hashes, and descriptive text are not accepted as image identity evidence. During report persistence, an SBOM document asset is linked to an imported OCI image asset only when the declared full manifest reference matches exactly or a bare SHA-256 manifest digest matches the exact digest suffix. The relationship is `describes_image`, carries the source SBOM SHA-256 and exact-match evidence, and is never inferred from tags or component metadata.
## Docker image inventory ingestion
Docker Engine `image inspect` JSON is imported through `POST /v1/engagements/{engagement_id}/docker-image-inventory` or `aptt assets import-docker-images`. The importer distinguishes the Docker image config ID (`Id`), mutable `RepoTags`, and immutable OCI manifest identities (`RepoDigests`). It creates separate config-image and OCI-image assets and links them only when both identifiers occur in the same Docker image inspect record. The normalized content-addressed artifact omits environment variables and redacts secret-like labels; the exact input SHA-256 remains available as provenance.
## Docker container inventory ingestion
Docker Engine `inspect` JSON can now be imported into an active Engagement through `POST /v1/engagements/{engagement_id}/container-inventory`. The importer records the exact source SHA-256 and stores a separate content-addressed normalized artifact with secret-like labels redacted, environment variables omitted, and host mount source paths excluded. It creates distinct container-instance and Docker image-config assets and records the explicit container-to-image edge. A host edge is created only when the inventory contains the operator-defined `aptt.host.id` label; no host is inferred from network addresses, Compose labels, container names, or daemon-local paths. Environment variables and host mount source paths are excluded from normalized evidence, and secret-like labels are redacted.
Docker's `.Image` value is stored as a Docker image configuration identifier, not as an OCI registry manifest digest. `Config.Image` remains a potentially mutable requested reference. Exact OCI digest-bound SBOM association remains separate and is not inferred by this importer.
## OCI image identity parsing

A strict OCI reference parser separates registry, repository, mutable tag, and digest. Only an explicit validated SHA-256 digest yields immutable identity; tag-only references remain non-immutable. The parser rejects malformed digests, invalid repository casing/components, malformed registry authorities, and out-of-range ports. It does not resolve tags or contact registries. SBOM-to-OCI correlation is implemented only for explicit immutable digest evidence and exact manifest identity matches; Docker and Kubernetes runtime inventory can link to OCI images only from exact runtime imageID digest references.


## Kubernetes inventory ingestion
Kubernetes API JSON (a single object, an object array, or a `kind: List`) can be imported with `POST /v1/engagements/{engagement_id}/kubernetes-inventory` or `aptt assets import-kubernetes --engagement-id ... --cluster-id ...`. The cluster identity is mandatory operator-supplied context; Kubernetes object metadata does not establish a globally unique cluster identity. The importer models clusters, nodes, namespaces, workloads, pods, and services separately, retaining object UIDs, resource versions, labels, selected runtime/configuration evidence, and import provenance. Supported workload kinds include Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, and ReplicaSets. Secrets and unrelated object kinds are not ingested; environment values, Secret data, volume source contents, and annotations are excluded. Secret-like labels are redacted.

Relationships preserve their semantics: namespace/cluster containment, ownerReference workload chains, pod scheduling to an explicitly named Node, Service selector matches, EndpointSlice targetRef routing, and pod-to-OCI-image runtime links. Service selector matches are declared configuration evidence, not proof of traffic. Runtime image links require an exact immutable SHA-256 manifest reference in container status `imageID`; mutable pod-spec image tags and incomplete IDs never establish image identity. Nodes are not mapped to external hosts based on names or addresses.


## 2026-12-06 Kubernetes RBAC inventory

- Extended Kubernetes snapshot ingestion to normalize Role, ClusterRole, RoleBinding, ClusterRoleBinding, and ServiceAccount resources. Cluster-scoped RBAC resources do not require a namespace; namespaced Roles and RoleBindings still do.
- RBAC rules retain bounded apiGroups, resources, resourceNames, verbs, and nonResourceURLs. Bindings preserve validated roleRef and User/Group/ServiceAccount subjects. ServiceAccounts retain only automountServiceAccountToken and imagePullSecret names; token Secret objects and credential contents are not imported.
- Added distinct asset identities for RBAC roles, bindings, ServiceAccounts, and external principals, plus evidence-backed grants_role, binds_subject, and uses_service_account relationships. RoleBinding subject references are not treated as proof of authentication, token possession, effective authorization, or compromise.
- Added PostgreSQL migration 0018 and parser regression tests for cluster-scoped resources, invalid role references/subjects, and secret minimization.
- Follow-up work: correlate static candidates with runtime authorization checks, token evidence, workload execution, and observed post-exploitation context. Do not equate a Role rule or binding with a reachable privilege-escalation path.


## 2026-12-06 Kubernetes RBAC analysis

- Added deterministic grant resolution from imported Role/ClusterRole and RoleBinding/ClusterRoleBinding records to explicit User, Group, and ServiceAccount subjects.
- Added resource authorization evaluation across verb, API group, resource, resourceNames, and namespace. A RoleBinding referencing a ClusterRole remains namespace-scoped; only ClusterRoleBinding grants cluster scope. resourceNames are matched literally, not treated as wildcards.
- Added non-resource URL matching and bounded risk indicators for wildcard authorization, Secret reads, Pod creation/exec, RBAC mutation, service-account token creation, and impersonation.
- Results are analytical grant records, not confirmed vulnerabilities. The analyzer does not infer token possession, authentication, effective runtime identity, admission behavior, reachable network paths, or successful privilege escalation. Missing role objects yield no resolved grant rather than guessed access.
- Parser and storage tests cover RBAC resource normalization, secret minimization, persisted graph edges, and deterministic permission checks. CI validation is pending after lint corrections.


## 2026-12-06 Kubernetes privilege-path analysis (initial)

- Added deterministic candidate-path analysis over normalized Kubernetes RBAC grants and explicit Pod/ServiceAccount inventory.
- Candidate classes include namespace-local Pod creation with existing ServiceAccounts, exact-name ServiceAccount TokenRequest, Pod exec, sensitive Secret reads, RBAC bind/escalate and binding mutation, and ServiceAccount/User/Group impersonation candidates.
- Each candidate retains actor identity, target identity where known, binding UID, role UID, rule index, required permissions, conditions, missing evidence, and status `potential`.
- RoleBinding remains namespace-scoped even when referencing ClusterRole. resourceNames are exact. ServiceAccount subjects with omitted namespace use the RoleBinding namespace; ClusterRoleBinding subjects without namespace remain unresolved.
- Pod exec does not imply access to the target Pod's API token. Token mount state accounts for Pod override, ServiceAccount setting, and unknown effective/default behavior. No token, Secret data, admission decision, or runtime credential is collected.
- Static candidates do not establish admission acceptance, quota/scheduling feasibility, successful TokenRequest, authentication, RBAC escalation-check bypass, network reachability, or command execution. Runtime verification and Planner integration remain future work.


### Kubernetes RBAC inventory follow-up — 2026-12-06

- [x] Surface evidence-linked RBAC grants and potential privilege paths in Kubernetes inventory import API and CLI responses.
- [x] Preserve a strict boundary between static potential paths and persisted Attack Graph relationships; only explicit inventory relationships are persisted.
- [x] Cover core/RBAC API-group semantics, Secret get/list/watch, and delete-only RoleBinding permissions.
- [x] Bound grant/path materialization and fail explicitly when analysis limits are exceeded.
- [ ] Correlate candidate paths with runtime authorization checks, token evidence, workload execution, and observed post-exploitation context before any path can be promoted to confirmed.


### Kubernetes impersonation analysis — 2026-12-06

- [x] Respect cluster scope for User/Group impersonation and namespace scope for ServiceAccount impersonation.
- [x] Preserve exact resourceNames on impersonation targets.
- [x] Recognize constrained-impersonation identity verbs in authentication.k8s.io.
- [x] Correlate constrained identity grants with impersonate-on action grants for the exact same authenticated subject; retain both grants' provenance and the action resource/scope.
- [x] Keep the ServiceAccount identity grant namespace separate from the target ServiceAccount namespace and the action permission namespace.
- [ ] Verify API-server version/ConstrainedImpersonation feature-gate state and observe successful impersonation/action requests before evaluating an effective path.


- [x] Preserve the namespace boundary on unknown-target ServiceAccount impersonation candidates.


### Kubernetes ephemeral-container capability analysis — 2026-12-06

- [x] Detect explicit core API `update`/`patch` permissions on `pods/ephemeralcontainers`.
- [x] Respect exact Pod `resourceNames` and RoleBinding namespace scope; ordinary `pods` update/patch does not imply ephemeral-container access.
- [x] Emit potential candidates for known Pods or preserve exact named targets when the Pod is absent from the imported snapshot.
- [ ] Correlate with Pod Security admission, admission policies, requested ephemeral-container configuration, runtime start, and observed access before treating injection as a successful path.


### Kubernetes kubelet API access analysis — 2026-12-06

- [x] Detect core API `get nodes/proxy` and preserve exact Node resourceNames.
- [x] Treat kubelet proxy access as potentially command-capable rather than read-only.
- [x] Keep RoleBinding namespace scope separate from cluster-scoped Node access.
- [ ] Correlate with kubelet authentication/authorization configuration, endpoint reachability, fine-grained authorization, and observed operations before confirming impact.


- [x] Apply Kubernetes resourceNames request semantics to constrained impersonation action grants, including collection-create and deletecollection exceptions plus list/watch field-selector requirements.


- [x] Evaluate constrained ServiceAccount identity permissions in the RoleBinding's grant namespace without incorrectly assigning that namespace to the target ServiceAccount; retain the target namespace as unknown absent separate evidence.
- [x] Re-evaluate constrained action grants against their own RoleBinding/ClusterRoleBinding scope and resourceNames before emitting candidate paths.
- [x] Restrict `impersonate:associated-node` candidates to ServiceAccount subjects; retain the node-name extra and matching Node identity as explicit missing runtime evidence.

### Kubernetes workload Pod-template control — 2026-12-06

- [x] Detect create/update/patch grants on supported workload resources in the correct API groups.
- [x] Preserve collection-create name semantics, exact update/patch resourceNames, and RoleBinding/ClusterRoleBinding scope.
- [x] Emit potential paths for workload Pod-template control without asserting a chosen ServiceAccount or successful runtime identity change.
- [ ] Add workload-template diffing and correlate accepted mutations with controller-created Pods, admission decisions, and runtime identity evidence.


- [x] Preserve an explicitly configured ServiceAccount name from each supported workload Pod template, including CronJob jobTemplate templates.
- [x] Correlate imported Pods to workload candidates through explicit UID ownerReference chains and retain observed Pod ServiceAccount references separately from the desired template identity.
- [x] Resolve known workload targets across namespaces for ClusterRoleBinding grants while retaining RoleBinding namespace boundaries.
- [ ] Diff workload templates across snapshots and correlate accepted mutations with admission decisions, controller reconciliation, newly created Pods, and runtime identity evidence.
- [x] Preserve template `automountServiceAccountToken` and report current owner-correlated Pod token-mount configuration without inferring token availability or use.


- [x] Compare Kubernetes workload Pod-template snapshots by cluster ID and stable workload UID; distinguish added, removed, and modified objects and ignore resourceVersion-only changes.
- [x] Fingerprint a bounded security-relevant template projection (ServiceAccount/token automount, Pod/container security contexts, host namespaces, sanitized labels, and normalized containers).
- [x] Parse bounded Kubernetes Audit Event/EventList records with secret-minimized fields and correlate workload API operations to snapshot template changes by API resource, namespace/name, optional UID, operation, outcome, and explicit capture window.
- [x] Parse bounded mutating admission webhook audit annotations (round/order, configuration, webhook, mutated flag) while discarding patch payloads and arbitrary annotations.
- [x] Join exact-UID successful in-window Audit Event correlations and mutating-webhook invocation metadata into workload-to-Pod temporal sequence analysis; reject name-only, UID-mismatch, denied, and out-of-window evidence from the strong sequence.
- [x] Correlate exact-UID successful Audit Events for intermediate ReplicaSet/Job and Pod creation along explicit controller ownerReference chains.
- [ ] Correlate audit request patch semantics, admission webhook decisions, controller reconciliation events, and runtime access before making causal claims or promoting any path to confirmed.

- [x] Add a unified read-only Kubernetes assessment result combining snapshot inventory, RBAC privilege candidates, workload template changes, Audit Event correlations, runtime temporal evidence, and controller audit chains.
- [x] Compare RBAC grants and derived privilege-path candidates across both snapshots, classifying added, removed, modified, and unchanged records without confirming exploitability.
- [x] Expose the aggregate through a CLI command and engagement-scoped API endpoint without persisting hypotheses as Attack Graph edges.
- [ ] Add persisted analysis/evidence lifecycle and deterministic Core Planner consumption; retain explicit confirmation requirements and never promote static/temporal hypotheses automatically.

- [x] Expose workload template snapshot comparison through the standalone CLI without persisting unconfirmed changes as findings or Attack Graph edges.

### Kubernetes workload temporal evidence — 2026-12-06

- [x] Correlate workload snapshot changes with Pod observations through explicit controller ownerReference UID chains.
- [x] Distinguish retained Pods, newly observed Pod UIDs, and Pods no longer present in the current inventory.
- [x] Classify Pod creation timestamps against explicit timezone-aware snapshot capture times; keep in-window ordering ambiguous and never interpret resourceVersion as time.
- [x] Compare observed Pod ServiceAccount references with the selected workload template identity without asserting credential availability or use.
- [ ] Correlate exact workload mutation time, API audit records, admission decisions, and controller reconciliation before making causal claims or promoting any path to confirmed.


- [x] Trace changed Deployment → ReplicaSet → Pod and CronJob → Job → Pod structures using exact ownerReference UIDs; implementation supports Job → Pod and direct StatefulSet/DaemonSet → Pod chains.
- [x] Require exact-UID, in-window, ResponseComplete 2xx audit events for changed workload, intermediate object creation, and Pod creation; preserve missing events as gaps.
- [x] Retain actor usernames as metadata only; do not infer controller identity or causal linkage from usernames or event order.
- [x] Add dedicated regression fixtures for standalone Job → Pod and direct DaemonSet → Pod chains; verify multiple child Pods and ambiguous/missing controller ownerReferences.
- [ ] Correlate admission patch semantics, controller reconciliation decisions, and runtime access before confirming any causal or privilege-escalation path.


### Kubernetes workload ServiceAccount and RBAC correlation

- Completed read-only joining of desired workload ServiceAccount settings, observed Pod identities via explicit ownerReference UID chains, and RBAC grant snapshot deltas.
- Remaining: persist the unified analysis/provenance, expose lifecycle-managed hypotheses, and feed evidence/coverage gaps into the deterministic Core Planner. No static or temporal hypothesis becomes a confirmed Attack Graph edge.


### Persistent Kubernetes assessment history

- Implemented append-only Engagement-scoped PostgreSQL storage for unified Kubernetes assessment results and provenance hashes, source sizes, capture window, analyzer version and actor.
- Added API create/list/retrieve operations; raw Audit Event source is not duplicated and history is not mutable through the API.
- Remaining: CLI history retrieval, provenance verification on read, and deterministic Core Planner evidence/coverage integration. Static and temporal candidates remain unconfirmed and are not Attack Graph edges.

- Added canonical result SHA-256 integrity verification on full history retrieval; CLI can optionally persist analyses and list/show saved records.


### Kubernetes deterministic follow-up planning

- [x] Add a deterministic Kubernetes evidence-gap planner over persisted assessment result structures.
- [x] Group equivalent potential RBAC paths while preserving binding/role/rule provenance and missing evidence.
- [x] Keep controller/audit/runtime temporal gaps separate from static RBAC privilege candidates.
- [x] Return bounded operator-facing recommendations without executable commands, task creation, or action dispatch.
- [x] Embed planner output in the unified Kubernetes assessment result and persist it under the existing immutable result hash.
- [ ] Integrate Kubernetes evidence gaps into the engagement-wide Core Planner and shared coverage model.
- [x] Add operator-approved conversion from a selected evidence recommendation into a normal task, preserving Scope, impact, mode, approval, audit, and cancellation controls.
- [ ] Correlate independently observed authorization decisions, admission outcomes, runtime identity, and actual access before any candidate can be considered confirmed.


### Shared evidence-gap and coverage contracts

- [x] Add canonical Core evidence-gap and coverage models.
- [x] Make Kubernetes recommendations conform to the shared FollowUpRecommendation contract and link them to canonical evidence gaps.
- [x] Expose engagement-level current Kubernetes evidence gaps and coverage projections from the latest verified analysis per cluster.
- [x] Preserve immutable source analysis provenance and distinguish historical snapshots from current projections.
- [x] Add a first network scan-report evidence-gap and coverage producer using deterministic follow-up recommendations.
- [x] Build a read-only Attack Surface projection over engagement assets, observations, classification claims, and persisted relationships; preserve provenance and separate confirmed relationships from hypotheses.
- [x] Add an asset-aware domain workflow projection using the existing Core Operations registry and entry-point discovery; retain profile-incompatible candidates and require Core Planner review for Scope/prerequisite evaluation.
- [x] Project canonical evidence gaps and observed surface evidence into the existing CoverageSummary contract; never infer complete assessment from inventory presence or absence of unresolved gaps.
- [ ] Connect surface, workflow, and coverage refresh to the event-driven task-result/evidence feedback loop and independently verified completion records.
- [ ] Generalize evidence-gap producers beyond the initial network adapter to web/API, source, dependency, cloud, Windows/Linux, and other assessment domains.
- [x] Implement operator-selected recommendation-to-task conversion through the existing task creation and policy enforcement path for Kubernetes analysis and saved network scan-report gaps.
- [ ] Add evidence ingestion that can resolve a gap only when independently sourced evidence satisfies its explicit requirement.


### Evidence Gap lifecycle foundation

- [x] Persistent engagement-wide Evidence Gap registry and append-only observation/status events.
- [x] Snapshot ingestion from saved network reports and newest Kubernetes assessment per cluster.
- [x] Deduplicate repeated ingestion of the same immutable source record.
- [x] Reopen previously resolved/inconclusive gaps when a later source record re-observes them.
- [x] API for analyst status updates and event history; unresolved/in-progress/inconclusive states remain separate from vulnerability confirmation.
- [x] Evidence-gap task bridge reads canonical state and source provenance from the registry.
- [ ] Content-addressed evidence attachment ingestion and independent provenance records.
- [ ] Evidence review rules and controlled transition to resolved.
- [ ] Generalized evidence ingestion from web/API, source, dependencies, cloud, Windows/Linux and other domains.


- [x] Add integrity-checked, append-only attachment of same-engagement immutable Task artifacts to Evidence Gaps.
- [ ] Implement evidence sufficiency evaluation against each gap's required-evidence list and analyst review before allowing `resolved`.


> **Implementation progress (2026-12-06, Kubernetes evidence normalization):** The persistent engagement Evidence Gap ingestion boundary now maps Kubernetes `missing_evidence` into canonical `required_evidence` and preserves cluster, RBAC path, actor/target and exact evidence-reference provenance. API regression coverage verifies the canonical record before task handoff. This closes a data-loss defect in the Kubernetes → shared registry adapter; the engagement-wide Core Planner, cross-domain arbitration and arbitrary-entry workflow remain open.


> **Implementation progress (2026-12-06, initial engagement Core follow-up projection):** Added a read-only engagement-level follow-up plan that correlates canonical persisted Evidence Gaps with source recommendations from the latest Kubernetes assessment per cluster and saved network reports. The plan carries engagement assessment profile/operating mode/impact/scope metadata, required evidence, source lineage and explicit operator task-handoff requirements. It does not create tasks, execute tools, or authorize scope. This is the first shared projection over network and Kubernetes sources; arbitrary lifecycle entry points, prerequisite evaluation, cross-domain branching and policy-aware recommendation filtering remain open.


## 2026-12-06 Core operation registry and arbitrary-entry planning

- Added a deterministic registry of selectable network, web/API, source/SBOM, and Kubernetes operations with explicit lifecycle phase, accepted entry-point types, required operator inputs, required evidence, expected outputs, action category, and evidence-producing prerequisite operations.
- Added an engagement-scoped API to list the operation registry and evaluate a selected operation directly. It does not require earlier lifecycle phases unless a selected operation explicitly declares their outputs as prerequisites.
- Missing operator inputs are returned as exact input requests. Missing evidence is mapped to registered producer operations; independent Kubernetes inventory/RBAC and Audit Event inputs are exposed as parallel backward branches.
- A ready inventory import exposes forward candidates for RBAC-path and workload-change review, retaining their remaining evidence requirements rather than treating the downstream work as ready.
- Every proposal remains read-only. No task is created or dispatched; the ordinary task lifecycle must recheck exact target, Scope, impact, operating mode, approvals, and audit before execution.
- Regression tests cover registry identity, arbitrary entry-point selection, missing prerequisites, parallel backward branches, forward candidates, incompatible entry points, impact-profile denial, and API/CLI behavior. The same Core builder is called directly by both interfaces.
- Still open: evidence-backed operation state/resume, full result-to-replanning feedback, broader domain operations, richer profile-specific capability constraints, and GUI/CLI parity. This is an initial registry/planner slice, not completion of Milestone 7.


### Core Planner evidence trust boundary — 2026-12-06

- Caller-provided evidence labels are now unverified claims, not proof that an operation prerequisite exists.
- The pure Core planner accepts a separate trusted `verified_evidence` mapping intended only for server-side canonical resolvers. Satisfied evidence prerequisites are returned with provenance metadata; raw caller labels are reported separately as `unverified_evidence_claims`.
- API and CLI compatibility inputs continue to accept evidence labels but cannot promote them to ready status. This deliberately tightens readiness until canonical resolvers are connected.
- Backward provider branches disclose accepted entry points and the provider operation's own missing input/evidence prerequisites.
- Added regression coverage for caller-asserted evidence, trusted evidence, and provider prerequisite disclosure.
- Remaining: implement canonical resolver adapters for task artifacts, Kubernetes inventory/analysis, saved reports and SBOM records; persist plans and connect Task → Result → Evidence → Replanning.


### Canonical Kubernetes evidence resolution for Core Planner — 2026-12-06

- Added an engagement-scoped evidence-source reference for immutable Kubernetes assessment analyses. The API and CLI use the same resolver; the GUI submits the same source-reference structure through the API.
- The resolver accepts no caller-selected evidence key. It derives supported keys only from the persisted analysis shape and storage lookup scoped to the current engagement.
- The storage retrieval path verifies the persisted analysis JSON digest. The resolver preserves the original inventory/audit source digests and explicitly records that those raw digests were verified at ingestion rather than recomputed (raw source documents are not retained in the analysis history).
- Inventory, RBAC bindings, audit events and workload snapshots can now satisfy corresponding planner prerequisites when present in the persisted analysis.
- Task artifacts, saved reports, SBOM artifacts and other domains remain unsupported as trusted Core evidence sources until their own semantic mapping and provenance rules are implemented.


### Persistent Core operation plan history — 2026-12-06

- Added migration `0022_core_operation_plans` for immutable engagement-scoped plan snapshots, including the original request, deterministic plan output, selected operation, entry point, actor, timestamp and SHA-256 integrity digest.
- API operation-plan evaluation now appends a snapshot and returns its stable plan ID/digest. Added bounded engagement history and single-plan retrieval endpoints.
- CLI `aptt operations history --engagement-id ...` reads the same persisted history; `aptt operations plan` now persists its result.
- Plans are snapshots only: they do not create tasks, approve actions, or execute tools. Task lifecycle integration and result-driven replanning remain open.


### Explicit Core plan → Task Manager handoff — 2026-12-06

- Added an operator-triggered API handoff from a persisted Core operation plan to the existing Task Manager.
- Only a plan with `ready_for_analysis` status and a still-registered operation/entry-point pair can be handed off.
- The operation action category is resolved from the server-side registry; callers cannot lower or substitute it. The operator must explicitly supply the concrete target, tool ID, actor and idempotency key.
- Task input preserves the immutable plan ID, SHA-256 digest, operation ID, entry point and original operator inputs.
- Task creation uses the existing storage lifecycle, so engagement status, current Scope decision, execution-impact ceiling, operating mode and approval requirements remain authoritative. The handoff does not start or dispatch a task.
- API tests cover successful handoff, plan lineage, idempotency, normal Task Manager status and rejection of plans with missing prerequisites.
- Still open: policy-aware automatic recommendation queueing, complete task-result/artifact ingestion into canonical evidence, result-driven replanning beyond the verified Worker-feedback slice, GUI parity after the GUI is ready, and broader operation coverage. API/CLI/TUI handoff-history parity is implemented.


### Core plan Task Result and artifact lineage — 2026-12-06

- Added an engagement- and plan-scoped read endpoint for Task results created through the explicit Core plan handoff.
- The resolver matches the exact plan ID, plan SHA-256, operation ID and entry point stored in the Task input; unrelated tasks and tasks from other engagements are excluded.
- Task result JSON is exposed as lifecycle-persisted data and explicitly marked as not independently signed.
- Each linked artifact's stored bytes are re-hashed and size-checked before metadata is returned. A failed integrity check is an error, not a silently downgraded artifact.
- Artifact integrity does not imply semantic correctness. Results are marked ineligible as Core prerequisite evidence until semantic review is implemented.
- API regression test covers successful Task completion, exact plan lineage and immutable artifact digest/size verification.
- Still open: append-only semantic review records, mapping reviewed artifacts to operation evidence categories, resolver integration for replanning, and CLI/GUI parity.


### Operator review of Core Task artifacts and evidence-backed replanning — 2026-12-06

- Added append-only `core_task_artifact_reviews` history with accepted/rejected decisions, reviewer, rationale, artifact digest and optional evidence category.
- Reviews require exact engagement → plan digest → Task lineage → artifact linkage, a succeeded Task, and a fresh SHA-256/size verification.
- Accepted evidence categories are constrained to the selected operation's declared `expected_evidence`; rejected artifacts cannot carry a category.
- The latest review per artifact is authoritative: a later rejection revokes the earlier evidence grant without deleting history.
- Core API and CLI planning now resolve accepted artifact reviews into trusted evidence records; raw caller-supplied evidence labels remain untrusted.
- Kubernetes evidence is cluster-context-bound: reviewed evidence for one cluster cannot satisfy prerequisites for another cluster.
- API tests cover acceptance, review history, evidence promotion into replanning, and revocation after a later rejection.
- CLI exposes `operations review-artifact` and `operations reviews` for the same append-only review lifecycle.
- Still open: stricter operation-specific target/context validation beyond Kubernetes cluster identity, additional evidence resolvers for network/web/source domains, and completion of the full Core-to-CLI parity contract. The existing GUI artifact-review panel is a narrow transitional PySide6 integration; it does not authorize broader GUI feature work or count as completion of GUI migration.


### GUI evidence-review workflow — 2026-12-06

- Extended Core Planner with a Task Results panel for the selected persisted plan.
- Added GUI access to plan-scoped Task Results and append-only artifact review history.
- Operators can accept or reject a specific artifact, provide reviewer identity and rationale, and select only an evidence category declared by the currently selected Core operation.
- Successful review refreshes both Task Results and review history; the next Core evaluation automatically resolves accepted evidence through the same server-side resolver as API/CLI.
- GUI remains a review client: it cannot override artifact ownership, Task completion, digest verification, operation evidence categories, or the server's review history.


### Database-enforced immutability for Core artifact reviews — 2026-12-06

- Added migration `0024_core_task_artifact_review_immutability` with a PostgreSQL trigger that rejects UPDATE and DELETE on review events.
- Application append-only behavior is now backed by a database-level invariant, matching the existing immutability model for Scope decisions, finding events and asset observations.
- Regression coverage attempts both direct UPDATE and DELETE and requires the database to reject both.


### Replanning lineage revalidation — 2026-12-06

- Before accepted Task artifacts can satisfy a Core prerequisite, the resolver now reloads the immutable persisted plan and revalidates its digest.
- It compares the Task's stored Core lineage against the exact plan ID, plan digest, operation ID and entry point. Missing/corrupt plans or mismatched Task lineage fail closed.
- Artifact byte digest, byte length and succeeded Task status continue to be rechecked at resolution time.


## 2026-12-06 — Delivery gate clarification: Core before GUI expansion

This section is an explicit sequencing decision and resolves ambiguity created by partial GUI features already present in the repository.

- **Current development priority remains Core-first.** Complete Milestone 7, then close the remaining required items in Milestones 0–6 in dependency-aware order. The exact unfinished checklist items in those milestones remain authoritative; a milestone is not complete because a later GUI/API screen can display a partial result.
- **Do not begin broad GUI feature work or the Tauri migration yet.** The existing PySide6 desktop client is transitional. Keep it buildable and preserve existing workflows; make only critical fixes or the smallest maintenance changes needed to validate Core contracts. Do not add new GUI-only business logic.
- The already implemented GUI Task Results/artifact-review panel is a limited integration slice, not GUI milestone completion and not a reason to continue expanding the GUI now. It must remain a thin client of the Core review API.
- **Before GUI migration resumes**, these Core exit gates must be met:
  1. Milestone 7 acceptance checklist is complete, including selected-operation prerequisite evaluation, trusted evidence resolution for supported domains, result-to-evidence-to-replanning feedback, deterministic branching/resume, and policy-aware operation eligibility.
  2. Required Milestones 0–6 have no unresolved foundational blocker for supported end-to-end workflows; CVE/CWE and PoC lifecycles, Scope/Policy, tool capability/adapter contracts, task/result recovery, reporting, and persistence have implementation-backed tests.
  3. CLI can exercise every currently supported Core workflow headlessly, with API/CLI parity tests and no GUI/API-server dependency for ordinary local operation.
  4. PostgreSQL migration, restart/recovery, artifact integrity, cross-engagement isolation, and security gates pass in CI.
  5. Documentation and implementation audit accurately identify supported, partial, unsupported, and deferred capabilities.
- After those gates, resume the target **Tauri 2 + React + TypeScript** desktop migration incrementally. Preserve PySide6 as fallback until feature parity, packaging, lifecycle, accessibility, and data-preservation acceptance pass.
- Complete autonomous desktop deployment and platform packaging before optional Milestone 8. Milestone 8 remains the final optional LLM integration and must not be a dependency of the standalone product.
- Until the gates are met, the next engineering work should be Core, CLI/API contracts, tests, security/reliability, and documentation—not new GUI screens.



### Headless CLI Task handoff and result inspection — 2026-12-06

- Added `aptt operations handoff` to create a Task from an integrity-verified ready Core plan without dispatching it.
- API and CLI now share one Core handoff service, preventing policy and lineage behavior from diverging between clients.
- Added `aptt operations task-results` to inspect lifecycle-persisted results and integrity-checked artifact metadata for the exact plan.
- Both commands preserve the existing Task Manager gates; result artifacts remain ineligible as Evidence until the append-only semantic review accepts an operation-declared category.


### Task target and planned-context consistency — 2026-12-06

- The shared API/CLI handoff now binds the concrete Task target to the context used to evaluate the selected operation: network target, web/API base URL, or source reference.
- A mismatched target is rejected before Task creation. Kubernetes cluster context continues to be carried separately through the operator-supplied cluster ID.
- Regression coverage verifies a network plan cannot be handed to a Task for a different host.


### SBOM normalized-component handoff — 2026-12-06

- [x] Preserve the complete validated normalized component list in engagement-scoped trusted `source.components` evidence, including component identity fields such as name, version, and PURL.
- [x] Reject malformed normalized component entries rather than reducing the inventory to a count or silently dropping entries.
- [x] Verify the API operation-plan response carries the component records and original artifact digest.
- [ ] Correlate SBOM components with runtime assets/services only through explicit, evidence-backed identity mappings; retain candidate confidence and source lineage.
- [ ] Correlate component PURLs/CPEs with advisory and vulnerability applicability evidence without treating an inventory match as a confirmed vulnerability.
- [ ] Persist correlation results and feed accepted/rejected review outcomes into deterministic replanning.


### SBOM evidence quality gate — 2026-12-06

- [x] Reject empty SBOM component inventories as insufficient to satisfy dependency-review evidence prerequisites.
- [x] Require every normalized component to carry a non-empty package name and a source-format marker matching its CycloneDX/SPDX document.
- [x] Cover empty, malformed, and valid normalized inventories with resolver unit tests.
- [ ] Add evidence-backed runtime attribution and package/advisory applicability correlation; inventory presence alone must not create a confirmed finding.



### OSV PURL identity and version consistency — 2026-12-06

- [x] Correct package-type parsing for normalized PURL identities.
- [x] Preserve qualifiers and subpaths while excluding only the version from package identity matching.
- [x] Reject duplicate case-insensitive RPM PURL qualifiers at SBOM source-provenance parsing; ambiguous `arch`/`distro` values cannot be collapsed by dictionary parsing.
- [x] Reject explicit SBOM version values that conflict with the version embedded in the PURL.
- [x] Cover matching/mismatching architecture qualifiers, package subpaths, and conflicting versions with regression tests.
- [ ] Add a Red Hat CSAF VEX client for per-CVE binary-RPM-aware documents from the official `vex-feed`; validate publisher, CSAF category/version, tracking CVE ID, document revision and source integrity, with bounded responses, caching and explicit not-found/unavailable states.
- [ ] Parse Red Hat CSAF product-tree branches and `default_component_of` relationships to bind a component PURL to its product CPE and exact full product/component ID; do not correlate by package name alone.
- [ ] Evaluate only explicit Red Hat VEX `product_status` entries (`fixed`, `known_affected`, `known_not_affected`, `under_investigation`) and preserve vendor-fix RHSA remediation references. Match binary RPM product IDs independently from SRPM IDs; never expand a source status to every binary subpackage without vendor-provided binary expansion.
- [ ] Add Rocky Linux Apollo errata integration or a verified official-data adapter for RLSA package/build status; keep advisory publication, build completion and repository availability as distinct states.
- [ ] Extend vendor advisory/backport correlation to remaining RPM-family vendors only where official package identity, product/release scope and fixed-build evidence are available; unsupported vendor EVR/release semantics must remain unknown.



### Red Hat CSAF VEX client foundation — 2026-12-07

- [x] Add an isolated per-CVE client for the official binary-RPM-aware `vex-feed`, with canonical CVE path construction, shared retry handling, six-hour response cache, and a 5 MiB streaming response ceiling.
- [x] Validate the Red Hat Product Security publisher identity, CSAF VEX category/version, exact tracking CVE ID, numeric document revision, status, and non-empty bounded revision history.
- [x] Parse bounded product-tree branches and exact `default_component_of` relationships; resolve component PURLs and parent product CPEs only through the explicit relationship, never package-name similarity.
- [x] Preserve explicit `fixed`, `known_affected`, `known_not_affected`, and `under_investigation` states independently, including vendor-fix RHSA URLs; reject dangling references, unknown product IDs, and conflicting duplicate statuses.
- [x] Keep SRPM and binary RPM product IDs/PURLs as distinct status subjects; do not propagate a source-package state to its binary subpackages.
- [x] Complete the parser/client regression suite in CI (run 47703303344: 772 passed, 3 warnings).
- [x] Integrate the client into Core component research and report evidence; preserve source URL, document revision, canonical content hash, product IDs, exact PURL/CPE identity, vendor status, and RHSA fix references. Attach evidence only on exact component PURL + product CPE + product-tree relationship matches.
- [x] Distinguish confirmed HTTP 404 (no record), persistent HTTP 429 rate limiting, transport failures, malformed/oversized JSON, and other HTTP/server unavailability through typed source exceptions.
- [x] Add conservative PURL canonicalization for vendor evidence matching: normalize package type and qualifier-key case, sort qualifiers, reject duplicate/invalid qualifiers, and preserve namespace, package name, version, qualifier values, and subpath; integration regression covers reordered qualifiers.
- [x] Verify canonical PURL matching and reordered-qualifier Core regression tests in fully green CI run 47706269689 (797 passed, 3 warnings; 86% line coverage); PostgreSQL schema, fuzz-smoke, Windows installer, and both container images passed. Scheduled fuzz campaign and GUI preview/package jobs were skipped.
- [ ] Verify the new status-aware Red Hat RPM evaluator in full CI: it matches the Red Hat RPM namespace/package identity and explicit product-tree CPE stream, supports versionless unfixed PURLs, preserves explicit architecture/distro/module qualifiers and SRPM-vs-binary separation, applies fixed-build EVR thresholds (`installed < fixed` means affected; `installed >= fixed` means fixed), keeps `under_investigation` unknown, and fails closed on version conflicts or ambiguous/mixed product streams. Unit and Core integration regressions have been added; this item remains unchecked until CI passes.

The parser computes a canonical JSON SHA-256 for the validated payload. This is a stable content identity, not a detached vendor signature or a hash of the original wire bytes. The adapter is now connected to Core component research and report serialization, but vendor assertions remain evidence only: package applicability and host-level conclusions are deliberately not inferred from VEX status alone.

### Debian/Ubuntu vendor advisory enrichment — 2026-12-06

- [x] Query Debian/Ubuntu packages through exact OSV ecosystem + package-name + version requests when a supported distro release qualifier is present.
- [x] Require and retain distro release in the cache identity; note that OSV's query endpoint does not provide a release-specific selector, so release-specific applicability is not independently established.
- [x] Evaluate Debian/Ubuntu OSV `ECOSYSTEM` ranges using dpkg-compatible epoch, upstream, revision, and tilde ordering.
- [x] Keep unsupported/malformed versions and unrecognized distro releases fail-closed.
- [x] Add Alpine APK version/release semantics and vendor release binding: require an explicit Alpine release branch, compare APK version tokens/suffixes/revisions, and keep missing or conflicting distro identity unknown.
- [x] Add conservative RPM EVR comparison and release binding for supported RPM PURLs: AlmaLinux, Azure Linux, Mageia, openEuler and Rocky Linux require matching distro release qualifiers; Red Hat requires an explicit matching CPE product stream; SUSE/openSUSE require explicit product ecosystem metadata. Unsupported or conflicting identity remains unknown.
- [x] Route supported Debian/Ubuntu, Alpine, and RPM distro PURLs through ecosystem/name/version OSV queries from Core research; retain distro/product identity in query grouping and cache keys, then apply the corresponding local dpkg/APK/RPM comparator to returned advisories. Unsupported or conflicting release identity remains an explicit lookup gap.
- [x] Preserve explicit RPM source-package provenance from CycloneDX 1.6+ `source-distribution` references and SPDX `GENERATED_FROM` relationships, including the source PURL and source component reference.
- [x] Query OSV separately for explicitly linked RPM source PURLs using the source package's exact name/EVR and validated vendor/release ecosystem; evaluate returned ranges against the source EVR, retain `applicability_subject=source_package`, and keep source advisories distinct from binary-package advisories even when advisory IDs match.
- [ ] Complete vendor-backed source-to-binary applicability mapping (including one-to-many SRPM subpackages), vendor backport/build provenance, and remaining distribution-specific release normalization; never infer that every binary subpackage is affected or vendor-fixed from a source advisory or upstream version alone.
- [x] Persist Docker runtime package attribution only through exact SBOM manifest → Docker config digest → running container evidence, with idempotent provenance and import-order-independent recomputation.
- [ ] Extend evidence-backed attribution to host processes, applications, and services; never infer installation or loading from package name/PURL/version alone.



### SBOM document-to-component provenance graph — 2026-12-06

- [x] Persist an engagement-scoped SBOM document asset for every integrity-backed SBOM import, not only BOMs that declare image digests.
- [x] Persist explicit `sbom_document --contains_component--> software_component` relationships with report/source digest and component identity provenance.
- [x] Add a deterministic Core resolver for SBOM document → exact OCI manifest digest → Docker image config digest → running container → component attribution; it ignores tags and requested image references and rechecks Docker inventory source hashes.
- [x] Persist derived `runs_component` relationships with append-only provenance and stable idempotency keys; recompute when SBOM, Docker image inventory, or Docker container inventory arrives later.


### Evidence-backed SBOM runtime attribution resolver — 2026-12-06

- [x] Implement deterministic exact-digest joins from SBOM-declared image digests through Docker image RepoDigests and image config IDs to running container Image IDs.
- [x] Require SHA-256 verification of the original Docker image and container inventory bytes before deriving attributions.
- [x] Preserve the component reference, exact manifest/config/container identities, Docker inventory source digests, and explicit evidence-chain description in each result.
- [x] Keep arbitrary `metadata.raw` fields out of the provenance trust chain; bind SBOM source/document/report hashes only through integrity-verified persisted artifact records.
- [x] Reject mutable tags, non-running containers, mismatched manifest digests, mismatched config IDs, and tampered inventory payloads.
- [x] Persist results as idempotent engagement-scoped `runs_component` relationships with SBOM report/source/document hashes, Docker import IDs/source/artifact hashes, and exact component/manifest/config/container identities.
- [x] Trigger recomputation after SBOM, Docker image, and Docker container imports so evidence arrival order does not change the result.
- [x] Verify normalized Docker artifact bytes and persisted SBOM raw/normalized metadata before using the internal persisted-input resolver; skip legacy SBOM rows lacking integrity hashes.
- [x] Cover storage-level order independence, repeat-import idempotency, mutable-tag rejection, and stopped-container rejection with PostgreSQL regression tests.
- [ ] Connect persisted runtime attribution relationships to Attack Graph and Planner; do not interpret these inventory links as proof of process-level package loading or exploitability.


### Interactive CLI workspace — verified foundation update (2026-12-07)

- [x] Bare `aptt` opens the interactive workspace only when both stdin and stdout are TTYs.
- [x] Non-TTY bare invocation prints concise conventional help and never waits for input; explicit `--help` remains non-interactive.
- [x] Project and Engagement selection/creation is available through guided menus, with independent assessment, operating, Scope, and execution-impact choices.
- [x] Tool catalog supports search across tool identity, domain, action, platform, and import format, plus a capability detail view that explicitly distinguishes declared integration from an executable adapter.
- [ ] Persist and restore active Project/Engagement context through an explicit, user-controlled context service shared by CLI and GUI.
- [ ] Add lifecycle-independent tool selection and launch through shared Core planning/Task Manager services, with real prerequisite and policy feedback.
- [ ] Implement Planner preview and explicit Task Manager handoff in the workspace; keep saving a plan separate from task creation.
- [ ] Implement reconnectable Task Manager views with real progress, events, attempts, artifacts, and lifecycle actions.
- [ ] Complete Windows/Kali interactive navigation, accessibility, resizing, packaging, and parity acceptance before selecting the final TUI framework.


### Interactive CLI workspace — context persistence (2026-12-07)

- [x] Persist active Project/Engagement IDs in a user-local context file; allow per-workspace isolation with `APTT_WORKSPACE_CONTEXT_FILE`.
- [x] Atomically replace context file; apply owner-only POSIX permissions; store no credentials or policy snapshots.
- [x] Validate restored IDs against PostgreSQL and ensure the Engagement belongs to the selected Project; clear stale or malformed context safely.
- [ ] Extract a reusable application context service for both CLI and GUI rather than keeping file persistence as a CLI presentation concern.
- [ ] Add scriptable `aptt context show/use/clear` commands over the same service.


### Active context command interface (2026-12-07)

- [x] Add `aptt context show`, `aptt context use`, and `aptt context clear` using the same persisted context file as the interactive workspace.
- [x] Validate Project existence and Engagement-to-Project ownership before changing active context.
- [ ] Move context resolution and persistence behind a reusable application service, then make CLI and GUI consume that service.
- [ ] Support human-readable Project/Engagement selection for scripts without requiring UUIDs.


### Shared workspace context service (2026-12-07)

- [x] Move persisted context model/store into the application layer.
- [x] Add shared service for select, restore, stale-reference repair, and clear.
- [x] Route interactive workspace and `aptt context` commands through the shared service.
- [x] Persist and restore the selected assessment stage across TUI and CLI Shell with schema-v1 compatibility.
- [x] Persist the active stage and per-stage `not_started` / `in_progress` / `completed` / `skipped` state on the Engagement; retain visit counts and append-only transition history.
- [x] Expose explicit start, complete, skip, revisit, progress and history workflows through CLI, CLI Shell, TUI Stage Hub and Campaign Discovery without automatic execution or forced stage ordering.
- [ ] Link prior standalone assessment work and Evidence into a campaign without copying records or losing provenance.

- [ ] Add GUI consumption when the Core and CLI operator workflows are ready.

**2026-12-20 implementation boundary:** the Engagement database is authoritative for the selected stage and per-stage progress. Local Workspace Context mirrors the selected stage for fast per-user resume. Stage selection does not mark a stage complete; transitions are explicit and append-only, revisits are allowed, and no stage ordering or tool execution is imposed. Linking existing standalone assessments into a campaign remains open.
- [ ] Add name-based selection and context-aware defaults for all applicable CLI operations.


### Assessment profile setup consistency — 2026-12-07

- [x] Define the canonical profiles as `black_box`, `gray_box`, `white_box`, and `hybrid` in the Engagement model and interactive CLI setup.
- [x] Preserve compatibility when reading legacy persisted `mixed` values by presenting them as `hybrid`.
- [ ] Extend the same profile selector to future per-asset/workflow overrides and the GUI setup flow; keep profile selection independent from Operating Mode, Scope Mode, Execution-Impact Profile, and Stealth Strategy.


### Campaign setup: lifecycle entry point and operator wizard — 2026-12-08

- [x] Add an independent, persisted campaign lifecycle entry point covering every currently modeled assessment phase; preserve existing engagements with the external-reconnaissance default.
- [x] Keep campaign lifecycle entry point distinct from operation-specific input entry points (for example, `ip`, `web_url`, `sbom`, or `audit_events`).
- [x] Expose lifecycle entry-point selection in interactive workspace and explicit `aptt engagements create` CLI.
- [x] Expose core Stealth Strategy profile, execution approach, rate, concurrency, collection depth, retry budget, and phase-pause preferences in guided campaign setup.
- [x] Canonicalize remaining Core operation profile declarations from legacy `mixed` to `hybrid`.
- [ ] Carry selected lifecycle entry point into all plan previews, saved plans, Task snapshots, campaign resume/reconnect views, and reports without restricting independent operation selection.
- [ ] Complete strategy editing/history UI in interactive workspace and adapter capability enforcement for strategy parameters.


## UX-CLI delivery plan and ongoing parallel development rule — 2026-12-08

The UX-CLI work is delivered in six ordered milestones. The current line-oriented numbered workspace is transitional and does not satisfy native TUI acceptance; Textual is the required framework.

1. **UX-CLI-1 — Navigation and workspace:** Textual application shell, dashboard, navigation, active Project/Engagement context, Project and Engagement workflows.
2. **UX-CLI-2 — Campaign management:** Scope, Assets, Evidence, Findings, Recommendations, Engagement configuration, and campaign lifecycle workflows.
3. **UX-CLI-3 — Core Planner and tools:** operation discovery, evidence-aware planning, lifecycle entry points, tool capability discovery and task preparation.
4. **UX-CLI-4 — Task Manager:** task creation, queue, approvals, execution previews, progress/reconnect, cancellation/retry, events and artifacts.
5. **UX-CLI-5 — Results and administration:** Reports, History, Timeline, Knowledge Base, Settings, Diagnostics and operational administration.
6. **UX-CLI-6 — Final verification and parity:** audit all 16 command families and 58 nested subcommands (74 parser entry points including roots), verify equivalent actions/results, test Windows/Kali/TTY/headless behavior, and qualify release packaging.

Order/dependency: finish UX-CLI-1 through UX-CLI-6 and establish full feature parity before shifting the primary focus back to broader Core/product expansion. This does not freeze Core bug fixes or foundational refactoring needed by the UX-CLI.

**Permanent rule after UX-CLI-6:** every subsequent product/Core capability is developed for the explicit CLI and Textual TUI in the same iteration, through shared Application Services/Core. There is no CLI-only backlog and no TUI follow-up phase. Tests must cover both interfaces and cross-interface state/result parity. Existing capabilities changed by a new feature or fix must also be regression-tested in both interfaces.



### Native Textual Project and Engagement workflows — 2026-12-08

- [x] Add Project archive action backed by the shared storage lifecycle API; preserve the storage rule that every active Engagement must be closed before its Project can be archived.
- [x] Add consistent keyboard shortcuts for Dashboard, Projects, Engagements, and Settings, with Pilot coverage for view transitions.
- [x] Clear the persisted active workspace context after a successful Project archive; retain the active context when archival is rejected.
- [x] Add Engagement listing, creation, selection, and close actions to the Textual workspace.
- [x] Route Project and Engagement selection through the shared `WorkspaceContextService`, retaining its Project ownership validation.
- [x] Add Pilot regression coverage for Project creation/selection, archive success and rejection, Engagement creation, selection, and closure.
- [x] Verify the complete Textual lifecycle, keyboard navigation, and localization regression suite in CI run #2814 (success); final manual Windows/Kali terminal qualification remains in UX-CLI-6.
- [x] Add metadata editing for active Projects and Engagements to Textual forms, backed by shared PostgreSQL storage APIs; preserve Project/Engagement lifecycle, scope, stealth strategy, and immutable strategy history.
- [x] Restore the selected Engagement ID together with the active Project/Engagement context, so edit/navigation workflows retain the same active campaign after application restart.
- [x] Restore visible DataTable cursor focus to the active Project and Engagement rows after context loading and table refresh; keep row selection separate from context restoration.
- [x] Verify active-row focus and localized empty-context rendering in CI run #2814 (success); manual terminal-size qualification remains in UX-CLI-6.
- [x] Stop replacing the language Select options from inside its own Changed handler; this prevented recursive/stale language notifications and unintended selector collapse.
- [x] Add interaction coverage for all Engagement configuration Select controls after locale changes, and assert the active Textual Screen remains mounted.
- [x] Verify locale switching, dropdown interaction, and persistence-failure rollback regression tests in CI run #2814 (success); manual Windows/Kali terminal qualification remains in UX-CLI-6.
- [x] Verify Project/Engagement editing and persistence regression coverage in CI run #2814 (success); Scope, Assets, Evidence, Findings, and all remaining screens are migrated and tracked under UX-CLI-2.
- [x] Add a persistent English/Russian language preference to the Textual workspace Settings screen; keep the conventional CLI language independent.
- [x] Apply runtime language changes to workspace navigation, Dashboard/Projects/Engagements headings, Engagement configuration labels and selector options, table status values, and supported validation/error notices without changing persisted enum values.
- [x] Add regression coverage for English ↔ Russian switching, persisted preference reload, and localized setup labels; CI verification remains pending.
- [x] Roll back the visible language Select value when preference persistence fails, and cover the failure path with a Textual Pilot interaction test.
- [ ] Extend localization to every newly migrated screen, validation message, status, and workflow action as UX-CLI milestones progress; verify language persistence and keyboard operation on Windows/Kali.

UX-CLI-1 implementation and CI acceptance are complete: CI run #2814 passed on commit a7d03f0. The Textual shell provides Dashboard, keyboard/sidebar navigation, persistent active Project/Engagement context, and full Project/Engagement create/select/edit/archive/close workflows. Final manual Windows/Kali terminal qualification remains part of UX-CLI-6. The presence of navigation entries or placeholder notices in later milestones does not count as feature parity.


### UX-CLI-2 — Campaign management implementation progress — 2026-12-08

- [x] Replace the Scope navigation placeholder with a native Textual workspace backed by the shared immutable Scope policy and decision storage APIs.
- [x] Provide a guided Scope policy editor with validated inclusion/exclusion rules, permitted action categories, timezone-aware validity bounds, change reason, and append-only version history.
- [x] Provide target/action evaluation in the active Engagement context and persist the resulting advisory decision; show missing policy and Scoped/Unscoped mode distinctly without blocking operator-selected actions.
- [x] Replace the Assets & Evidence navigation placeholder with an engagement-scoped asset inventory, asset-observation registration, and provenance observation inspection.
- [x] Add an engagement-scoped asset relationship workflow with human-readable target selection, typed relationship creation, required evidence references, provenance display, and shared Core enforcement that both assets belong to the active Engagement.
- [x] Add Pilot coverage for successful asset relationship creation, missing evidence-reference validation, and rejection of assets outside the active Engagement.
- [x] Replace the Findings navigation placeholder with a finding inventory, lifecycle status updates, audit notes, and append-only finding event inspection.
- [x] Add a dedicated Recommendations workspace with engagement-scoped recommendation inspection and lifecycle status updates.
- [x] Add Textual Pilot interaction tests for Scope policy versioning/decision recording, asset observation registration/provenance display, finding lifecycle updates, and recommendation lifecycle updates.
- [ ] Verify all new campaign-management screens and existing workspace regressions in CI; fix any failures without weakening assertions.
- [x] Add scanner-file import to the native Assets & Evidence workspace for every currently supported parser format, using a bounded UTF-8 read and the shared application import service; persist normalized report results and retain source name/SHA-256 provenance.
- [x] List imported reports within the active Engagement, inspect report summaries and source hashes, and refresh engagement Findings/Recommendations after import; interactive imports do not silently perform online enrichment.
- [x] Expose original scanner artifact retention status, media type, byte size, and SHA-256 verification result in report details; show an explicit integrity failure instead of claiming the artifact is valid.
- [x] Add application, storage, and Textual Pilot regressions for source-byte retention, report/Engagement isolation, and integrity-verification failure presentation.
- [x] Extract scanner parsing/report construction into `vre.application.assessment` and route the explicit CLI analysis workflow through the same application service used by Textual.
- [x] Retain original non-SBOM scanner source bytes in the existing immutable report-source artifact store, enforce the source SHA-256 and 64 MB storage ceiling, and expose engagement-scoped retrieval with content-integrity verification.
- [x] Add a versioned Stealth Strategy editor to the Engagement workspace for profile, execution approach, rate, concurrency, collection depth, retry budget, scheduling windows, defender awareness, telemetry, detection objectives, stop conditions, recovery plan, and phase pauses; require a change reason and use optimistic version checks.
- [x] Show the active campaign's Stealth Strategy version/profile and lifecycle entry point, and expose append-only strategy history in the Engagement workspace.
- [x] Apply shared visual styling to campaign tables, detail panels, forms, focus/selection states, and status presentation; add a narrow-terminal mount/layout regression.
- [x] Extend English/Russian localization to campaign navigation, Scope, Evidence, Findings, Recommendations, Stealth Strategy controls, table headers, lifecycle statuses, asset types, relationship types, and campaign selectors; verify locale changes preserve selected values.
- [ ] Migrate the remaining specialized Docker and Kubernetes asset inventory/import, analysis-history, and review workflows from the explicit workspace into native Textual screens using their existing Core services.
- [ ] Verify the complete UX-CLI-2 workflow, Textual CSS, strategy versioning, scanner import service, and regression suite in CI; fix any failures without weakening tests.
- [ ] Perform manual terminal qualification on Windows and Kali and close remaining campaign form validation/accessibility gaps before milestone acceptance.

UX-CLI-2 remains in progress. The native Evidence workspace registers asset observations, imports supported scanner formats into engagement-scoped report history, exposes normalized report details and provenance, and now retains original non-SBOM scanner bytes as integrity-checked evidence. Campaign tables/forms and English/Russian localization are being applied incrementally. Do not mark the milestone complete until the complete campaign workflow, CI acceptance, and manual terminal qualification gates pass.


## Lifecycle documentation status and deliverables

The lifecycle documentation plan tracks the specifications and traceability materials being consolidated for APTT. It records completed documentation, outstanding coverage, and the next planned deliverable.

- [x] Complete a source inventory for all twelve lifecycle stages, distinguishing existing implementation from documented product targets.
- [ ] Consolidate the canonical 12-stage lifecycle specification without changing the agreed stage names or order.
- [ ] Expand each lifecycle stage into an independently usable specification: purpose, entry conditions, inputs, operations, outputs, evidence, states, integrations, failure handling, and acceptance criteria.
- [ ] Produce the dedicated PoC Engine specification, covering discovery, analysis, diagnostic generation, exploit generation, user-authored/imported PoCs, validation, repair, versioning, provenance, usage guidance, and CVSS assessment.
- [ ] Specify cross-cutting Core contracts: Project/Engagement, Scope, Evidence/provenance, Asset, Finding, Planner, operation registry, Task Manager, Access Context, Session, Attack Graph, Cleanup, Audit, and Reporting.
- [ ] Build a requirements traceability matrix linking each requirement to lifecycle stage, milestone, Core/application service, CLI/TUI/GUI/API surface, tests, and verified implementation status.
- [ ] Reconcile lifecycle specifications and traceability with the existing milestones and CLI/TUI delivery plan; document dependency gaps without inventing milestone mappings.
- [ ] Audit documentation consistency, internal links, terminology, and implementation-readiness claims.

See [the lifecycle documentation plan](documentation-workstream.md) for the detailed scope, status definitions, deliverables, and current documentation progress.

### Command-first CLI Shell with contextual convenience (mandatory UX requirement)

The persistent CLI Shell is a **command-line environment first**, not a menu collection and not a terminal copy of the GUI. Interactive guidance must reduce repetitive administration without taking commands away from experienced operators.

- Preserve the full ordinary CLI command surface, subcommands, meaningful arguments/options, help, completion, scripting behavior, machine-readable output, and non-interactive CI usage. Do not remove or hide commands merely to make the Shell look more interactive.
- The Shell uses the same parser/dispatcher and Core application services as one-shot `aptt ...` commands. It must not maintain a second command implementation or duplicate business logic.
- The operator may use explicit commands naturally, while contextual prompts, pickers, previews, and guided input are available when they genuinely reduce friction. Menus are optional navigation aids, not the primary or exclusive interaction model.
- Opening a campaign establishes a visible active context. Subsequent commands resolve the active campaign/engagement, target, Scope/policy, profiles, strategy, and saved preferences automatically where unambiguous. Do not require repeated UUIDs or long sets of flags for routine actions.
- Command-line arguments remain available as explicit overrides. Configuration precedence is deterministic and documented: explicit command arguments override active context; active context overrides user configuration; documented defaults are last.
- Ask only for missing, operation-specific required inputs. Do not force users through a full setup wizard or ask them to recreate Campaign, Engagement, Task, Plan, or other internal records for each action. APTT creates and links internal records through shared services as needed.
- Context selection and switching are explicit, visible, persistent according to user settings, and safe: never silently switch the active engagement or inherit another engagement's authorization, Scope, credentials, approvals, or policy.
- Provide concise command examples and contextual suggestions, but preserve discoverability of the complete command tree through `help`, `--help`, and completion.
- Bare `aptt` offers the interface choice (TUI or CLI Shell); `aptt tui` and `aptt shell` enter directly. Existing one-shot commands such as `aptt <command> ...` remain compatible, fast, and non-interactive.
- New Core capabilities become available through the shared command registry/parser-dispatcher and the TUI's shared application services. Adding a capability must not require reimplementing its business logic separately for Shell and TUI.

Illustrative interaction (names are examples; actual command names follow the canonical command registry):

```text
$ aptt
aptt> campaign open internal-audit
aptt[internal-audit]> stages open reconnaissance
aptt[internal-audit/reconnaissance]> scan
aptt[internal-audit/reconnaissance]> findings
aptt[internal-audit/reconnaissance]> tools run nmap
```

The same operations must remain callable through explicit one-shot commands and scriptable arguments when needed. This example does not prescribe removing flags or making the Shell menu-driven.

Acceptance criteria:
1. An operator can perform routine campaign actions without repeatedly supplying internal IDs or the same configuration flags.
2. Every supported ordinary CLI command remains callable inside the Shell with the same semantics as one-shot CLI invocation.
3. Explicit arguments override contextual defaults predictably; help and completion expose both normal commands and available contextual behavior.
4. The Shell remains usable without navigating menus; guided prompts appear only for missing required inputs or when explicitly requested.
5. Bare launch selection, direct `shell`/`tui` launch, and fast non-interactive commands all work without loading unrelated interactive runtimes.
6. CLI Shell and TUI use shared Core services and have functional parity for implemented capabilities.



### CLI Shell palette acceptance

The Shell must render typed arguments in warm cream (`#f2ead8`), valid commands in clearly visible light green (`#9BE6A8`), and invalid commands in red. Muted olive/ swamp green is not acceptable for valid commands. Automated tests must assert these semantic colors.


### Per-tool configuration parity (CLI Shell + TUI)

Every integrated tool must publish a shared, machine-readable option schema. Each option is individually configurable and documented with its native flag, description, type, accepted values, default, conflicts, and execution impact. Presets are convenient starting points only: operators can combine flags, change values, save profiles, and supply supported custom arguments. The CLI Shell offers a command-driven interactive editor plus explicit arguments for scripting; the TUI offers searchable grouped controls and a live argv preview. Both consume the same metadata, validation, profile resolution, and command builder.

Nmap is the baseline: configure `-sV`, `-sC`, `-O`, `-p`, `-T0`–`-T5`, and `--script` independently, with clear descriptions and validation. The final process invocation is an argv vector, not a shell string. Invalid or conflicting options must be rejected before launch. Preserve advisory Scope metadata, operator-selected tool parameters, user-configured resource limits, output capture and evidence provenance; do not add permission gates. New tools cannot be considered integrated until their option schema is available in both interfaces and covered by shared tests.


## CLI Shell and TUI tool configuration progress — 2026-12-15

A first shared tool-option schema slice is implemented for Nmap. Tool capabilities can declare typed native options and operator-facing metadata; Nmap currently documents `-sV`, `-sC`, `-O`, `-p`, timing templates `-T0`–`-T5`, and `--script`. The adapter validates supported values and conflicting script selectors and builds argv vectors without shell interpolation. The regular CLI/CLI Shell expose option discovery and a non-executing Nmap argv preview. The TUI exposes Nmap flag toggles, live argv preview, and selected-tool option descriptions. CLI Shell context prompt and nested help/completion were improved without replacing the command interface with menus.

This work is partial. Continue with persisted per-tool profiles, shared profile resolution, a generic schema-driven editor for all executable adapters, full TUI/CLI Shell option parity, and end-to-end tests that prove the displayed argv is exactly the argv passed through the existing Scope/impact/approval-gated execution path. No execution-safety gates may be bypassed by configuration or preview commands.


> **Implementation progress (2026-12-22, Worker feedback and durable handoff lifecycle):** Successful Core Worker Task feedback now refreshes the campaign Discovery projection; accepted/rejected artifact reviews create distinct feedback revisions. Discovery keeps only the latest successful snapshot per Task attempt, so a newer empty candidate set clears stale suggestions. CLI `discovery show` exposes source-bound follow-up candidates and their plan command. The explicit Core plan-to-Task handoff is persisted in PostgreSQL with source Task/attempt/candidate provenance, immutable source-plan digest validation, plan-level idempotency, live Task status and restart-safe history. The same lifecycle is visible through API, CLI and TUI. Migration 0049 backfills existing plan Tasks. This remains an operator-selected handoff; automatic policy-aware recommendation queueing is still open. The same candidate provenance is now resolved by one shared validator in CLI, API, and TUI; TUI carries it from Discovery into plan persistence, and API clients can submit the same source reference. Full CI passed on 2026-12-22 (run 50930778666). The cross-interface provenance extension also passed full CI (run 50933704497).


> **Implementation progress (2026-12-22, structured CWE evidence):** Existing CWE Intelligence now consumes a bounded allowlist of structured security metadata from Nuclei JSON and SARIF 2.1.0. Curated low-confidence indicators cover transport/certificate settings, database transport, wireless cryptography, container privilege, cloud public access, default credentials, Android exports, management authentication, IAM/RBAC wildcard permissions, Windows service paths, password policy, unsafe deserialization, SQL input flow, object-level authorization, and weak key length. Only safe boolean/enum values are retained in normalized metadata; original report bytes remain a separate audit artifact. Persisted hypotheses retain source-field provenance, domain, prerequisites, missing evidence, and alternative explanations. Follow-up planning now preserves canonical Engagement Finding identity when correlating persisted hypotheses. This is a partial evidence-ingestion and Planner integration slice; broad multi-domain CWE acceptance, additional structured sources, and diagnostic confirmation remain open. No broad CWE roadmap checkbox is marked complete by this note.


> **Implementation progress (2026-12-22, CWE-to-operation provenance):** CWE follow-up operation candidates now carry the originating action's CWE ID, asset key, canonical Finding IDs, source families and corroboration state, resolved-asset context, related hypothesis evidence gaps/preconditions/validation guidance/alternative explanations, and contradictory evidence references. Candidate context explicitly records that target binding has not occurred and that operator binding plus normal Scope/impact/prerequisite checks remain required. API regression coverage verifies both a multi-source web finding and a persisted cloud CWE hypothesis. This closes the provenance-loss gap between CWE correlation and domain operation discovery; it does not add new executable adapters, create Tasks automatically, validate hypotheses, or claim completion of Milestone 7.


> **Implementation progress (2026-12-22, CWE plan lineage):** An operator-selected CWE follow-up candidate can now be carried into an immutable Core operation plan by action ID. The API rebuilds the current follow-up projection and rejects stale actions or operation/entry-point mismatches instead of trusting caller-supplied provenance. The plan retains the canonical Finding IDs, asset context, corroboration state, related hypotheses, and evidence gaps. Explicit asset binding is checked against the resolved CWE source asset. Task creation and execution remain separate operator-controlled steps; this closes a provenance handoff gap, not the broader M7 iterative-discovery acceptance criteria.


> **Implementation progress (2026-12-24, complete Core handoff history):** Core handoff history now supports stable compound keyset pagination on `(created_at, handoff_id)`, with a bounded complete-history reader that fails closed above 10,000 records. Campaign Discovery consumes the complete handoff history rather than a fixed latest-500 slice, while interactive recent-history views remain intentionally bounded. Regression coverage verifies compound cursor progression, safety-bound overflow rejection, and the persisted handoff lifecycle. This does not change plan-level idempotency or enable automatic Task creation/execution.


> **Implementation progress (2026-12-24, complete Core handoff history):** Core handoff history now supports stable compound keyset pagination on `(created_at, handoff_id)`, backed by a matching PostgreSQL index. A bounded complete-history reader fails closed above 10,000 records. Both campaign Discovery entry paths consume the complete handoff history; the CLI and API recent-history interfaces expose stable continuation cursors while retaining bounded pages. Regression coverage verifies cursor traversal, incomplete-cursor rejection, safety-bound overflow rejection, and persisted handoff lifecycle behavior. This does not change plan-level idempotency or enable automatic Task creation/execution.


> **Implementation progress (2026-12-24, complete handoff projection and usable page continuation):** Post-Worker Discovery refresh now consumes the complete bounded Core handoff history rather than a fixed latest-500 slice, matching the explicit Discovery refresh path. API and CLI handoff history now use one-row look-ahead pagination, report whether another page exists, and expose a continuation cursor only when needed; CLI preserves its legacy JSON-array output unless `--page-info` is requested. Invalid, partial, and timezone-naive cursors are rejected at the interface boundary. This improves history completeness and operator navigation without changing Task dispatch or handoff authorization.


> **Implementation progress (2026-12-24, TUI Discovery history parity):** TUI plan creation and Campaign Discovery now resolve Worker feedback and Core handoff lineage from the same complete bounded history readers used by CLI, API and the shared refresh service. The TUI's explicitly recent Task activity feed remains bounded; only candidate freshness and Discovery projection inputs use complete history. This removes a cross-interface divergence where older Worker candidates or handoffs could disappear from TUI planning after the recent-event window.


> **Implementation progress (2026-12-24, Task attempt history):** Added a deterministic attempt-history projection over immutable Task lifecycle events and attempt-scoped artifacts. A Worker dispatch opens an attempt; completion, failure, block, cancellation acknowledgement, and lease expiry close it with distinct outcomes. Expired leases are explicitly classified as uncertain rather than ordinary failures. API exposes `GET /v1/tasks/{task_id}/attempts`, CLI exposes `aptt tasks attempts`, and the TUI Task view shows attempt outcomes and artifact counts alongside lifecycle events. The projection is bounded and reports when its event history may be truncated; it does not infer that a retry is safe or replay external actions.


> **Implementation progress (2026-12-24, Task Queue observability):** Added a PostgreSQL aggregate view of the complete Engagement queue, independent of the recent Task list limit. It reports exact counts by lifecycle state and tool, queued work, operator-waiting work, running tasks, active/expired leases, oldest queued age, and next lease expiry. The same read-only projection is exposed through `GET /v1/engagements/{engagement_id}/task-queue`, `aptt tasks queue`, and the TUI Task overview. It does not claim Worker capacity or liveness because the current Worker does not persist a separate heartbeat registry.


> **Implementation progress (2026-12-24, reviewed Task retry lifecycle):** Retrying a failed or blocked Task now requires an explicit acknowledgement that the previous attempt may already have produced external side effects and a non-empty operator reason. The transition is rejected while the Engagement is inactive, and the acknowledgement, reason, and previous attempt number are preserved in the immutable event. A retry clears the previous attempt's current start/finish markers so the next Worker dispatch establishes a new attempt window. CLI, API and TUI expose the same guarded transition; automatic retry remains disabled for uncertain external outcomes.


> **Implementation progress (2026-12-25, Task dependency graph):** Tasks can now declare immutable same-Engagement prerequisites before dispatch. PostgreSQL persists dependency edges, rejects cross-Engagement references, duplicates, self-dependencies and recursive cycles atomically, and exposes prerequisite status through API and CLI. Worker selection excludes queued Tasks until every prerequisite succeeds; failed, blocked or cancelled prerequisites are surfaced as terminal dependency failures instead of being silently dispatched. This is the first dependency-aware scheduling layer; bulk plan materialization and dependency-aware operator visualization remain future work.


- [x] Evaluate complete NVD configuration trees independently per verified runtime container, scoped to the exact SBOM report ID and source digest; preserve container-only candidate matches and unknown host applicability.
- [ ] Establish complete host-level applicability from verified host/container/component inventory and explicit relationship evidence.

## 2026-12-26 — PoC authoring and exploit-generation milestone

Generated/imported PoC source remains editable by the operator in the TUI, CLI editor and API. Changes create new immutable history revisions rather than freezing the PoC. Added a bounded read-only CWE-639 proof (single GET, no response-body read or redirects, low-privilege credential supplied through an environment variable) and editable exploit-development scaffolds for other CWE contexts. Full vulnerability-specific exploit coverage and sandboxed execution remain future work.
