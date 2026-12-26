> **Current audit:** this file is a chronological implementation log and contains historical snapshots. The latest source-level status is maintained in [docs/current-state-audit.md](current-state-audit.md), audited against `main` at `c8984f72c74080864c27cba2e188d75ad2a5e8f3` on 2026-12-26. CI run [51836269398](https://github.com/pohib/us3fult00l/actions/runs/51836269398) is the verification run for that base; check its current conclusion before treating it as passed. Do not treat older “latest CI”, readiness, or implementation statements below as current without checking the current-state audit.


## Current intelligence and M7 audit — 2026-12-19

This is a current-state index, not a replacement of the dated historical entries below. The CVE and CWE subsystems are partially implemented and must be continued in place.

- **CVE Intelligence:** NVD CVE/CPE/keyword lookup, CISA KEV enrichment, NVD exploit references, GitHub repository and Exploit-DB metadata, OSV PURL/version advisory lookup, and Red Hat CSAF VEX RPM package/product-stream correlation are present. Exact source-specific lookup states and conservative applicability evaluation preserve unknown/failed/deferred results. Linux and Windows no-CVE inventory follow-ups already exist and are regression-tested. Remaining breadth limitations are vendor coverage beyond supported Red Hat RPM VEX and unsupported/ambiguous CPE/product identities; public PoC source retrieval/review belongs to the shared PoC Engine lifecycle.
- **CWE Intelligence:** deterministic indicators, provenance, low-confidence candidates, selected multi-domain coverage, persistent PostgreSQL hypothesis records/events, report-ingestion materialization, artifact-backed validation, alternative explanations and Planner follow-up candidates are present. Remaining work includes broad evidence-driven domain coverage, complete Django/DRF object-access analysis, Blackbox/Hybrid CWE-639, and unified CVE/CWE PoC lifecycle.
- **M7 integration:** Discovery, Classification, Attack Surface, Domain Workflow Registry, Core Planner, Worker feedback and Task handoff already exist. The remaining work is their complete iterative evidence loop and persisted recommendation-to-Task/Campaign lifecycle, not replacement implementations.
- **Delivery order:** the Roadmap and milestone reconciliation prescribe M7 before remaining required M0–M6 work, then standalone product completion and GUI, with optional M8 last. Older chronological audit text must not override this order.

See [the current-state audit](current-state-audit.md), [source inventory](lifecycle/source-inventory.md), and [data-source matrix](data-sources.md) for the latest bounded implementation evidence.
# Existing implementation audit

Audit date: 2026-12-17  
Audited branch: `main`  
Latest verified full green CI: [run 50055286774](https://github.com/pohib/us3fult00l/actions/runs/50055286774) for commit `c6dc9cc8669e9f90d0e2f1b9eb265b5f569d461d` — Quality (Ruff and pytest: 1455 passed, 3 warnings), PostgreSQL schema upgrade/downgrade/re-upgrade, fuzz-smoke, Windows installer checks, non-root container builds, and TCP/UDP Worker execution checks passed. Scheduled fuzz campaign and GUI preview/package jobs were skipped by workflow conditions; they are not reported as passed.  
Project readiness snapshot: **38%** as of 2026-12-17; see [README](../README.md#project-readiness) and [weighted roadmap snapshot](roadmap.md#project-readiness-snapshot--2026-12-17). The percentage is a weighted product-readiness estimate, not test coverage or code volume.

## Scope and interpretation

This audit checks the code that exists today against the product architecture and acceptance rules in [the roadmap](roadmap.md). It does not treat roadmap-only features as implemented merely because they are described there. The repository now has a substantial CLI/TUI, API, PostgreSQL, Worker and Core foundation, but it is not yet the complete GUI-and-CLI penetration-testing platform.

## Red Hat CSAF VEX integration — 2026-12-07

The isolated binary-RPM-aware client/parser under `src/vre/sources/redhat_csaf.py` passed its initial parser/client regression suite in CI run 47703303344. It validates Red Hat publisher and per-CVE tracking metadata, parses exact product-tree component relationships, preserves all four vendor status categories and RHSA vendor-fix URLs, keeps SRPM/binary RPM status records separate, and enforces a bounded streaming response limit.

The adapter is connected to `research_components()` for RPM SBOM components. CI run 47705242770 verified this Core integration and the typed HTTP source-error handling: confirmed HTTP 404 (`SourceNotFoundError`), persistent HTTP 429 (`SourceRateLimitedError`), transport failures (`SourceTransportError`), malformed/oversized responses (`SourceMalformedResponseError`), and other HTTP/server unavailability. Vendor assertions are attached through the explicit product-tree relationship after Red Hat RPM namespace/package identity and product-stream matching. The report retains raw vendor status, source URL, document revision, canonical payload hash, product IDs, and RHSA references, alongside a separately derived package-applicability result.

A subsequent PURL canonicalization change now normalizes package-type case and qualifier ordering/key case while rejecting duplicate or invalid qualifier keys. It uses URI-correct percent decoding/encoding (literal `+` is not treated as a space) and preserves namespace, package name, version, qualifier values, and subpath. The helper and reordered-qualifier Core regression tests passed the quality job in run 47706269689: **797 passed, 3 warnings, 86% line coverage**, with Ruff successful. The full workflow completed successfully, including both non-root container image builds; scheduled fuzz campaign and GUI preview/package jobs were skipped. The new `src/vre/correlation/redhat_vex.py` evaluator now handles versionless unfixed PURLs, explicit architecture/distro/module qualifiers, SRPM-vs-binary separation, Red Hat product-stream matching, and fixed-build RPM EVR thresholds. Raw vendor status remains separate from derived package applicability; `under_investigation`, version conflicts, unsupported EVRs, and ambiguous product-stream outcomes remain unknown. Unit and Core integration tests have been added, but this implementation is not yet CI-verified and is not included in the last-green-run claim above. The canonical JSON SHA-256 is a content identity, not a vendor signature or original wire-byte digest. See the [roadmap implementation slice](roadmap.md#red-hat-csaf-vex-client-foundation--2026-12-07).


## Campaign-wide Stealth Strategy foundation — 2026-12-07

The current branch now contains a typed campaign-level `StealthStrategy` model, independent visibility and execution settings, bounded collection parameters, telemetry/detection objectives, stop conditions, and recovery metadata. Engagement creation accepts the strategy through the API and CLI and persists it in PostgreSQL. Core operation plans include phase-specific strategy context for arbitrary lifecycle entry points without changing operation availability, Scope decisions, execution-impact checks, or operating-mode dispatch semantics. Task records snapshot the Engagement strategy and task-creation events record its selected profile and execution approach.

Regression coverage includes phase guidance, controlled detection-validation context, invalid/unbounded settings, independence from Operating Mode and Scope Mode, and Engagement/task persistence. The Red Hat fixed-EVR fixture now derives the component PURL from the installed version, preventing mismatched test identity.

**Verification status:** the latest workflow run [47713134936](https://github.com/pohib/us3fult00l/actions/runs/47713134936) is pending at the time of this audit update. The previous run [47712576354](https://github.com/pohib/us3fult00l/actions/runs/47712576354) passed Ruff, PostgreSQL migration, Windows installer, and fuzz-smoke, but its test job reported 806 passed and one failed due to the Red Hat fixed-EVR fixture mismatch; that fixture has since been corrected. Do not treat the current Stealth Strategy integration or VEX threshold regression as CI-verified until the latest full quality job passes.

Adapter-specific enforcement of strategy parameters, versioned post-creation Engagement updates, immutable strategy-change history, and end-to-end resume/retry propagation remain open. The product-readiness estimate remains 33% pending CI verification and completion of those integration milestones.


## Current implemented surface

- Python package and installable `aptt` CLI entry point, with the public `aptt` namespace temporarily delegating to the legacy internal `vre` implementation.
- Scanner input detection and parser adapters for the formats documented in [scanner compatibility](scanner-formats.md).
- Normalized host, service, finding, CPE, CVE candidate, source-evidence, and follow-up recommendation models.
- NVD CVE/CPE and keyword research, CISA KEV enrichment, GitHub repository metadata references, and Exploit-DB metadata references.
- Conservative product identity/CPE correlation and report comparison.
- PostgreSQL report history through SQLAlchemy 2.1/Psycopg 3, persisted recommendation states, CLI text/JSON reports, and local FastAPI endpoints.
- Initial persistent Project and Engagement records with stable UUIDs, status, objective, assessment profile, operating mode, and declared scope metadata; CLI and local API can create/list/retrieve workspaces and update project/engagement lifecycle state.
- Initial persistent asset inventory slice: project-scoped canonical asset identities, explicit Engagement-to-asset links, engagement-scoped append-only observations with source/confidence/details/timestamps, and CLI/API add/list/show/observation-history operations. Reports with parsed host/service evidence automatically upsert host assets and report-linked observations inside the report transaction. Composite foreign keys prevent cross-project links; API/CLI reads require the selected Engagement association. This is not yet the complete asset graph, target discovery pipeline, cross-engagement reviewed correlation, or evidence attachment system.
- The Engagement model stores `assessment_profile`, `operating_mode` (`manual`/`assisted`/`automated`), `scope_mode` (`scoped`/`unscoped`), and `execution_impact_profile` (`passive`/`low_impact`/`active`/`intrusive`) as independent settings. All are persisted and exposed through CLI/API engagement creation. Manual/Assisted/Automated dispatch semantics are connected to persistent Task Manager state transitions and the background Worker: Manual tasks wait for operator start, Assisted tasks wait for approval, and Automated tasks may queue when policy permits; the mode itself never grants permission. The execution-impact profile is enforced as an independent action ceiling for both Scoped and Unscoped decisions: passive permits passive collection, low-impact adds low-impact discovery, active adds active scanning/authenticated checks/diagnostic validation, and intrusive permits all declared ScopeAction categories. This ceiling never grants authorization; it can only deny an action.
- Engagement-linked reports, engagement-filtered report history, and recommendation status persistence isolated by engagement; legacy unassigned reports and their global recommendation status behavior remain available.
- Engagement-level recommendation registry deduplicates stable recommendation IDs across report snapshots, preserving first/last seen, occurrence count, latest report, and current status while keeping original per-report snapshots intact.
- Engagement-level finding registry now aggregates stable source-aware finding identities across saved reports, preserves immutable report snapshots, tracks first/last seen, occurrence count, latest report, and analyst lifecycle state (new/confirmed/false_positive/accepted/fixed). Status transitions and first-seen events are stored in an append-only, database-enforced event log with actor/note metadata and CLI/API history access. Semantic cross-source merging, finding notes, and evidence attachments remain open.
- Unified Engagement timeline now aggregates saved reports, task lifecycle events, Scope decisions, asset observations, and finding lifecycle events with normalized timestamps, actor, entity, summary, and source details. CLI/API support bounded chronological retrieval. Recommendation state changes and other missing event sources remain outside this first timeline slice.
- Initial native PySide6 GUI shell uses the HTTP API only (no direct database access), with project/engagement selectors; project creation and lifecycle actions; an Engagement setup dialog for assessment profile, Manual/Assisted/Automated operating mode, Scoped/Unscoped mode, and execution-impact ceiling; and an initial Scope Manager with version history plus a policy editor for IP/CIDR/hostname/domain inclusions and exclusions, permitted action categories, validity windows, and change metadata; a separate Scope decision history view exposes allow/deny outcomes and decision reasons. Read views cover assets, findings, recommendations, tasks, evidence artifact metadata/downloads, reports, timeline, and tool capabilities, with initial asset/finding/recommendation/task lifecycle actions. Evidence downloads are SHA-256 verified against the API response before saving. The CI quality job installs the optional PySide6 dependencies and runs headless GUI construction/navigation, engagement setup, Scope rule parsing, policy-history, decision-history, Evidence inventory, and hash-verified artifact download tests. This remains an initial workspace slice: evidence preview/annotation/search, advanced filtering, full asset/finding workspaces, remote connection profiles, complete lifecycle coverage, and platform packaging are not complete.
- Alembic-managed PostgreSQL schema baseline covering projects, engagements, reports, and recommendation registries; schema creation no longer occurs at application runtime.
- One-time SQLite-to-PostgreSQL import command (`aptt-import-sqlite`) for preserving legacy workspace, report, and recommendation records; SQLite is not a runtime backend.
- Initial deterministic, evidence-gap-driven follow-up recommendations, including service-version identification, protocol-specific metadata collection, port-coverage gaps, and OS fingerprinting when host platform evidence is missing. Recommendations remain proposals; the PostgreSQL-backed Worker now has five bounded integrations: Nmap, passive Subfinder, low-impact HTTPX, single-domain dnsx, and scoped Nuclei. Each adapter is limited to its declared action contract and Scope/Task lifecycle. Other catalog tools are not executable integrations, and PoCs are not automatically executed.
- Declarative tool capability registry with domain/action/platform/import-format filters, explicit integration levels, and a separate `can_execute` check; catalog expanded to 62 tool entries across the major pentest domains. Catalog additions remain non-executable unless a concrete adapter exists; Nmap, Subfinder, HTTPX, dnsx, and Nuclei are executable only for their declared action contracts and implemented Worker dispatch paths.
- Scope policy API requests contain only technical target/action/time controls and audit metadata; legal authorization references, authorizing-party attestations, and confirmation timestamps are not required or collected. Historical JSONB policy fields are ignored for backward compatibility.
- Scope policy foundation: deterministic target/action/time-window evaluation; PostgreSQL append-only versioned policy snapshots and immutable decision records protected by database triggers; API and CLI operations to create policy versions, evaluate targets, and inspect history. Scope is a technical target boundary, not a legal authorization workflow: authorization-reference/authorizing-party/confirmation fields are not required, and third-party metadata does not act as an authorization gate. Decision records are recomputed from the current persisted policy while holding an engagement row lock.
- Scope enforcement is implemented as a reusable PostgreSQL-backed execution boundary and is connected to Task Manager's Nmap, Subfinder, HTTPX, dnsx, and Nuclei Worker adapters. Scoped engagements require a persisted policy; Unscoped engagements deliberately omit the Scope target allowlist and still create immutable decisions, while execution-impact limits, task permissions, approvals, and execution-time controls remain independent. The Worker revalidates the decision before dispatch and the Nmap executor checks it again immediately before process creation. This does not yet constitute the complete Scope Manager: DNS/address/redirect/alias binding, URL path-prefix rules, per-target overrides, mode-change audit workflow, trusted authenticated actor identity, universal enforcement for future adapters, and emergency stop remain open. API/CLI actor labels are caller-supplied audit metadata, not authenticated identities.
- **Scope mode:** Engagement persists `scoped` (default, backward-compatible) or `unscoped`. A Scoped engagement without a saved policy is denied rather than silently failing open. Explicit Unscoped creates an immutable decision with policy version `null`, validates target syntax/request consistency, and skips only Scope target matching; it does not require each discovered target to be added to an allowlist. Execution-impact ceilings apply in both modes, and the execution gate verifies the decision mode still matches the active Engagement. Mode-change audit workflow and GUI selection remain incomplete. Unscoped is not legal authorization and does not bypass independent permissions, approvals, or execution controls.
- **Task Manager foundation:** migration 0004 adds PostgreSQL `tasks` and append-only `task_events`, including engagement/idempotency uniqueness, Scope decision lineage, task input/result snapshots, attempt counters, and timestamps. CLI and API can create/list/show tasks, transition lifecycle states, and read event history. Creation performs queue-time Scope/impact evaluation and applies Manual/Assisted/Automated dispatch semantics; duplicate idempotency keys return the existing task. Worker dispatch rechecks the active engagement, operating/impact profile snapshots, original Scope decision lineage, and current Scope/impact policy before moving a queued task to running. The shared lifecycle state machine covers approval, dispatch, completion, failure, unlimited retries from failed state, cancellation requests, and worker cancellation acknowledgement. The latest implementation adds a native asynchronous Worker loop with bounded concurrency, PostgreSQL task claiming, expiring ownership leases, heartbeat renewal, dispatch-time Scope/impact revalidation, stale-lease recovery without automatic replay, and persisted task artifacts. The Worker supports Nmap discovery/service-detection profiles, Subfinder passive subdomain collection, low-impact HTTPX origin discovery for IP-literal and hostname HTTP(S) URLs, single-domain dnsx inventory, and scoped Nuclei vulnerability scans; HTTPX hostname answers each receive their own Scope decision and pinned-address revalidation. Each discovered Nmap TCP port receives its own preflight decision and the multi-port gate rejects mixed policy-version snapshots (Nmap hostnames/CIDRs remain blocked until DNS/range matching is bound to Scope), invokes NmapExecutionService (which performs its own immediate pre-process Scope Gate check), records the detected Nmap version, observes cancellation requests and cancels the executor coroutine so its process-group termination logic runs, enriches parsed results through the existing deterministic research functions, persists an Engagement-linked report and follow-up recommendations, and saves attempt-versioned discovery/service-detection XML/stderr, normalized JSON, and report JSON with SHA-256 provenance. A successful discovery remains reportable if the optional service-detection pass is denied or fails. The native CLI exposes `aptt worker`; Compose installs Nmap, Subfinder, HTTPX, dnsx, and Nuclei in the dedicated Worker image. Remaining gaps include robust OS-process recovery after abrupt Worker death outside container supervision, distributed scheduler fairness/dependencies/priorities, authenticated actor identities, and additional executable adapters. Task artifact metadata and raw-byte retrieval are now available through CLI/API.
- Initial adapter contract: argv-only command specifications, local executable/version probing, bounded subprocess execution, timeout/cancellation/output limits, and an injected Scope Gate interface. Initial Nmap adapter detects the local binary/version, builds a validated bounded TCP-discovery command, and normalizes XML output with a source SHA-256. `NmapExecutionService` persists a preflight Scope decision, blocks denied targets, invokes the subprocess executor with the persistent execution-time gate, and normalizes successful output with task-correlated source metadata. It is now invoked by the background Worker for queued Nmap quick_tcp tasks; raw XML, stderr, and normalized JSON are retained as immutable task artifacts. Subfinder and HTTPX have separate concrete adapters; remaining tool catalog entries remain non-executable.

## Corrections made during this audit
- Removed legal authorization attestations from the Scope policy model. Scope policies now express technical target/action/time rules only; they do not collect authorization references, authorizing-party confirmations, or confirmation timestamps, and third-party status is not treated as legal authorization evidence.
- Added a Kali end-to-end functional smoke-test runbook covering CLI, parsers, API, PostgreSQL persistence, Projects/Engagements, Scope modes, recommendations, and the supported Nmap Worker path.
- Refreshed Linux and Windows installer launchers so normal commands do not rebuild images, rerun migrations, or print Compose lifecycle summaries; installer health checks authenticate against the API using the generated token. Linux and Windows contract checks are now part of CI. Windows CI validates PowerShell syntax and launcher invariants, but a full Docker Desktop clean-install/upgrade cycle on a physical Windows host remains unqualified.
- Updated the Kali test runbook and input-mode documentation to use container-visible `/input` and persistent `/app/data` paths, and to authenticate host-side Compose API requests with the bearer token. PostgreSQL operations documentation now covers the active Worker service and non-destructive recovery from a retained-volume password mismatch.
- Reworked the installed CLI launcher into a standalone, shell-syntax-checked script with regression tests for symlink invocation, help without service startup, quiet routine Compose startup, and no repeated build/migration execution.
- Updated the Linux installer health check to honor the configured `APTT_PORT`; routine CLI calls no longer print Compose lifecycle summaries or start the one-shot migration service.
- Kept native API binding loopback-only by default; non-loopback binds require both `APTT_API_TOKEN` and `APTT_ALLOW_NON_LOOPBACK_API=true`, and middleware enforces Bearer authentication for non-loopback clients. Compose publishes the API only on host loopback.
- Changed bare `aptt` invocation to display help; API startup is explicit through `aptt serve`.
- Made terminal recommendation output explicit that commands are proposals only; users remain responsible for legal permission, while configured technical Scope/action/impact controls remain independent.
- Added CLI recommendation status updates through `aptt recommendations set-status`.
- Added `enrich` and `store` controls to API analysis requests to match the existing CLI controls.
- Added persistent report identifiers to saved reports and API responses, including in-memory ID recovery for older report JSON that predates the field.
- Added scanner input provenance metadata: caller/file source name and SHA-256 of decoded input before parser normalization. This is metadata only; raw scanner files are not yet retained as first-class artifacts.
- Made service-state handling case-insensitive and improved CLI output-file error handling.
- Bounded CLI file/stdin/paste reads to the same 2,000,000-character limit enforced by the API request model.
- Preserved NVD CVSS version and vector alongside the score, and included them in terminal reports.
- Added explicit per-service vulnerability lookup states (`not_attempted`, `completed`, `partial`, `failed`, `deferred`) so deferred or failed NVD requests cannot be mistaken for successful no-CVE research.
- Removed remaining user-facing legacy VRE branding from parser errors and default source User-Agent strings.
- Replaced the SQLite runtime storage layer with SQLAlchemy 2.1/Psycopg 3 and PostgreSQL JSONB, made `APTT_DATABASE_URL` explicit, and rejected SQLite URLs.
- Added PostgreSQL 19.0 CI service coverage for storage tests and migration bootstrap/downgrade/re-upgrade.
- Added a non-root Docker image and Compose services for PostgreSQL, migrations, API, and CLI; the container API requires a bearer token and is published on host loopback only.
- Added a one-time SQLite importer that reads the source in read-only mode, refuses to merge into non-empty target tables, writes all recognized records transactionally, and preserves report IDs; synthetic legacy-schema tests pass.
- Added PostgreSQL backup/restore runbook documentation, weekly Dependabot checks, and current stable GitHub Actions releases.
- Updated the container runtime to Python 3.15 and validated the non-root image build in CI.

## 2026-12-06 product-scope clarification

- APTT is a penetration-testing platform, not a Vulnerability Management or remediation-tracking product.
- SBOM/component history exists to support target/asset attribution, attack-surface reconstruction, version/applicability research, comparison of assessment observations, and attack-path analysis.
- Do not add patch-management queues, remediation ownership/SLA/status tracking, application-fix workflows, or remediation verification as product capabilities.
- Findings and reports may contain analyst-facing defensive recommendations as part of normal pentest deliverables; APTT does not track whether an organization implements them.
- PoC diagnosis and revision are part of exploit engineering. Repeated assessment of an environment after changes is a new pentest activity, not a remediation/retest workflow.
- Cleanup/recovery remains in scope only for artifacts or changes introduced by the assessment itself.
- The next component work must prioritize evidence-backed runtime mapping (component ↔ container/host/application/service), assessment-snapshot comparison, vulnerability applicability, and attack-graph/Planner integration. No host association may be inferred from package identity alone.


## Confirmed gaps — do not mark as implemented

These remain roadmap work, not defects that can be solved by changing labels or adding placeholder screens:

1. **Workspace and authorization:** Project → Engagement persistence, versioned Scope policies, immutable decisions, CLI/API policy operations, queue-time checks, and Nmap Worker execution-time revalidation exist. `scope_mode=scoped` requires a saved policy; `scope_mode=unscoped` explicitly skips only target allowlist matching and does not require adding discovered targets to Scope. Absence of Scope is therefore supported without silently converting a Scoped engagement to Unscoped. Execution-impact limits, approvals, engagement state, task lineage, and the immediate pre-process gate still apply. Remaining gaps: DNS/address/redirect/alias binding, URL path-prefix rules, per-target overrides, complete mode-change audit, authenticated actor identity, universal enforcement for future adapters, GUI Scope management, and emergency stop.
2. **Tool execution layer:** scanner import/parsing, the argv-only adapter contract, bounded subprocess executor, Nmap command builder/XML normalizer, PostgreSQL Scope Gate, native Task Manager Worker, and Nmap handoff are implemented. The Worker persists attempt-versioned raw XML/stderr, normalized results, and report artifacts with SHA-256 provenance, and exposes task artifact metadata/content through CLI/API. The Worker currently supports bounded Nmap discovery/service-detection profiles, passive Subfinder, low-impact HTTPX origin probes, single-domain dnsx inventory, and scoped Nuclei scans. Each path has distinct target and action boundaries; this is not broad multi-tool execution coverage. Remaining gaps include wider hostname/CIDR and DNS/redirect binding where unsupported, broader adapter coverage, managed terminals, watched-directory ingestion, and universal future-adapter enforcement.
3. **Full assessment lifecycle:** PoC identity/revision management and non-executing static validation now exist, but diagnostic/exploit generation, applicability/runtime validation, execution, initial access, live access contexts/sessions, internal reconnaissance, privilege escalation, sessions/C2, persistence/post-exploitation research, lateral movement, cleanup/recovery, and lifecycle-wide reporting remain incomplete.
4. **Evidence artifacts:** Worker-produced task artifacts are persisted immutably with task/engagement provenance, SHA-256, metadata, API retrieval, and an initial GUI inventory/download flow that verifies the hash before saving. Scanner-import source names and hashes are recorded, but the original imported scanner input is not yet retained as a retrievable raw artifact; evidence preview, annotation, search, retention, and broader source ingestion remain open.
5. **Isolation and state ownership:** recommendation statuses are engagement-scoped for engagement-linked reports. Legacy unassigned reports retain the prior global status namespace. Project-wide access control, asset ownership, evidence ownership, and complete cross-entity isolation remain incomplete.
6. **API security:** explicit non-loopback opt-in and shared bearer-token authentication are implemented. Per-user/project authorization, token rotation/revocation, idempotency, TLS termination, and secure remote/LAN deployment are not implemented. Compose remains host-loopback-only.
7. **Packaging and GUI:** the complete PySide6 desktop GUI, Windows installer, Kali DEB desktop integration, native release artifacts, clean-install/upgrade tests, and Windows/Kali CI matrix are not implemented. An initial PySide6 GUI shell and its first workspace actions now exist; the full desktop product and packaging remain roadmap work.
8. **Localization and operations:** complete Russian/English localization, a full migration/upgrade policy beyond the initial Alembic baseline, automated backup/restore and retention, secure credential storage, secrets redaction, tamper-evident audit, and restart-safe background-task recovery are not implemented. A documented backup/restore runbook and a transactional one-time SQLite importer are present; importer tests pass against a synthetic legacy schema, but real historical database files still require operator validation.
9. **Namespace migration:** public package and executable names are APTT, but implementation modules still live under `src/vre`. The compatibility bridge is temporary; the internal migration and its compatibility/removal tests remain open.
10. **Quality gates:** current CI runs Ruff and pytest on Ubuntu/Python 3.12 against PostgreSQL 19.0, validates Alembic upgrade/downgrade/re-upgrade, fuzz-smoke, Docker Compose configuration, and a non-root Python 3.15 image build. It does not yet qualify Windows/Kali artifacts or run the configured strict mypy check.

## Audit completion rule

A roadmap checkbox may be marked complete only when the corresponding Core implementation, client/API behavior where applicable, negative and boundary tests, persistence/recovery behavior, documentation, and required CI evidence exist. A passing parser test does not establish that the broader assessment lifecycle is implemented.


## 2026-12-04 implementation follow-up

- The uploaded application identity assets are now present under `assets/icons/app/`: SVG source, ICO, and 256/512/1024 PNG variants. The PySide6 desktop entry point resolves the SVG from the installed Python package or from the source checkout. The wheel configuration includes the SVG resource.
- Added a semantic SVG navigation set under `assets/icons/ui/` for Dashboard, Projects, Engagements, Scope, Scope decisions, Evidence, Assets, Findings, Recommendations, Tasks, Reports, Timeline, and Tools. The desktop sidebar now displays these icons. Resource paths are validated and retained for the lifetime of the window; tests cover asset resolution and path traversal rejection.
- Follow-up recommendations now carry an explicit `execution_profile`. The current Nmap service-version recommendation is tagged `service_detection`; it is marked executable only because that exact profile is implemented by the Worker. Other Nmap NSE/coverage command templates remain operator guidance even though the Nmap adapter exists. This prevents a generic Nmap adapter flag from incorrectly implying that every Nmap command can be executed.
- Added a `host-shell` capability at `command_guidance` maturity for Linux package-inventory commands. These commands remain operator-run; APTT does not claim a remote shell or host-shell execution adapter.
- CLI recommendation output now distinguishes a specific implemented execution profile from command guidance that has no matching APTT adapter. The deterministic follow-up planner and command generation remain Core functionality and do not depend on an LLM.

- The GUI Task Manager now opens a non-blocking task detail dialog from the Details action or a table double-click. It loads the persisted task snapshot, append-only lifecycle events, and immutable artifact metadata from the existing task API endpoints. Artifact bytes continue to be downloaded and SHA-256 verified through the Evidence workspace. Tests cover endpoint requests, event-field mapping, artifact rendering, and dialog screen bounds.

- Task details now expose state-aware lifecycle controls. The GUI only offers transitions valid for the current state: start, approve, retry from any failed task regardless of previous attempt count, and cancel. Attempt counters remain for audit and artifact lineage only; there is no configured maximum retry count. After a successful transition the detail view reloads the task snapshot, event history, and artifact metadata. The API remains authoritative and rejects invalid transitions; the GUI does not bypass the shared task state machine.

- The Assets workspace now exposes an asset detail view with the engagement-linked asset record and append-only observation history. The UI reads identity and observations through the engagement-scoped API routes, and displays provenance, confidence, observation details, and creator metadata. Asset IDs are included in the table for stable selection; detail access remains constrained to the active engagement.

- The Findings workspace now opens a finding record and its engagement-scoped append-only analyst history. The detail view reads the canonical finding record and lifecycle events through the existing API, including the persisted transition status, actor, note, and timestamp. The shared Details action now covers Tasks, Assets, and Findings; compact-window layout regression coverage includes all three workspaces.

- Removed the hard task retry cap end-to-end: task creation no longer accepts `max_attempts`, the shared state machine permits repeated retries from `failed`, the GUI keeps Retry available regardless of attempt count, and migration `0008_remove_task_retry_cap` removes the obsolete PostgreSQL column/constraint. Attempt counters remain for audit, event history, and artifact lineage. Regression tests exercise seven Core cycles and twelve API retry cycles.
- The Engagement setup dialog now uses a screen-fitted scrollable form with Save/Cancel controls outside the scroll viewport. Regression coverage verifies all assessment-profile, operating-mode, Scope-mode, and impact-profile options remain reachable on a compact 560×440 dialog.

- Expanded the deterministic Follow-up Planner with an explicit OS-fingerprint evidence gap for live hosts that have no OS match. It proposes a bounded Nmap OS-detection command, records the missing platform evidence and expected fingerprint output, and remains operator guidance rather than claiming an implemented executable profile. Hosts with existing OS match evidence do not receive the duplicate recommendation.

- Linux package-inventory follow-up is now driven by the host's Linux OS fingerprint rather than by a prior NVD lookup returning zero CVE candidates. The Core therefore requests distro release and package revision evidence even when vulnerability research is deferred, partial, or failed; the command remains read-only operator guidance and is deduplicated per host.

- Added Windows host inventory follow-up planning. A Windows OS fingerprint now produces a read-only PowerShell command for OS edition/build/architecture, installed application versions/publishers, and hotfix metadata. The new `windows-shell` capability is explicitly `command_guidance` with no execution adapter; it is not represented as remote PowerShell or automated host access. Regression tests cover the generated command and its non-executable maturity.

- The Engagements workspace now has a read-only Details view for the persisted assessment configuration and Scope policy version history. It uses the existing API only and keeps Unscoped mode distinct from historical policy records; no settings are silently changed when viewing details. GUI tests cover the loaded configuration, policy history, and dialog screen bounds.

- Added a conservative Active Directory hypothesis to deterministic follow-up planning: only when the same live host has a Windows platform fingerprint and confirmed-open TCP/389 (LDAP) and TCP/445 (SMB), APTT proposes a targeted SMB OS-discovery and LDAP RootDSE metadata command. SMB alone does not trigger an AD assumption. The command remains guidance-only; it does not enumerate users or execute remotely.


## 2026-12-04 Knowledge Base implementation

- Added the canonical offline-first Markdown corpus at repository root under knowledge-base/. The supplied top-level taxonomy and its subcategory directories are represented in the repository; category README files describe coverage and explicitly remain incomplete until substantive reviewed articles exist.
- Added the master KB index and the seven 00-KB-Core documents. The core articles establish deterministic command generation independent of LLM, evidence provenance/integrity, repeatable research, source reliability/freshness, tool-output interpretation, and structured troubleshooting.
- Added the offline KnowledgeBase reader/search service. It resolves the source checkout or packaged corpus and supports an explicit APTT_KB_PATH override. It parses article metadata, exposes categories/articles/sources, performs deterministic local search, and validates metadata plus relative Markdown links. It does not connect to PostgreSQL, the API, or the network.
- Added initial CLI operations under aptt kb: categories, search, show, sources, and validate. The commands call the same local KB service and are handled before any database-backed command path.
- Added a dedicated Knowledge Base sidebar entry separated from assessment navigation, with a category/article tree, local search, article reader, and source list. This workspace is independent of Project/Engagement selection and does not change assessment records.
- Added a Knowledge Base SVG navigation icon and included the Markdown corpus/icon in wheel packaging.
- Added service, CLI, and GUI regression tests for deterministic search, source extraction, metadata/link validation, offline CLI use, article navigation, and compact-window layout. CI status must be checked before declaring this work validated.
- Remaining: full substantive article population across all domains/tools; exact supplied multi-file tool chapter sets; richer metadata schema and validation; generated search index and rebuild command; import/export/update safety; CLI coverage reporting; planner-to-KB provenance links; source freshness workflow; complete GUI filters/history/related-article navigation; packaging verification on native Windows/Kali/macOS artifacts.


- Expanded the initial corpus beyond the Core: substantive articles now cover CVE record lifecycle, CVSS v4.0, CWE mapping, CPE/NVD applicability, CVE research, false-positive reduction, engagement methodology, evidence-linked reporting, and network-discovery coverage.
- Completed the supplied chapter-file sets for all seven explicitly enumerated tools: Burp Suite (00–11), FFUF (00–10), Metasploit (00–11), Nikto (00–11), Nmap (00–09), Nuclei (00–10), and SQLmap (00–11). Articles include tool-specific source references and explicitly distinguish operator guidance from APTT's actual adapter/import maturity. OWASP ZAP now has substantive Knowledge Base chapters; its runtime adapter maturity remains separately tracked.
- Hardened KB corpus validation against duplicate/invalid stable IDs, missing metadata/source fields, unsupported article statuses, malformed source URLs/reliability labels, broken local links, and links escaping the corpus root. Symlinked Markdown files are excluded from corpus traversal.

- Added a host-native KB command entry point using only Python standard-library dependencies. Linux/macOS launchers invoke host python3 and Windows uses py -3; if unavailable, the launcher falls back to a one-shot CLI container without starting PostgreSQL, API, or Worker services. A launcher regression test verifies that the native path does not invoke Docker.

- Added reviewed topic articles for 12 web vulnerability classes (authentication, authorization, CSRF, file upload, IDOR/BOLA, path traversal, session management, SQL injection, SSRF, SSTI, XSS, XXE) and framework-specific security for Django, Django REST Framework, and FastAPI. The articles separate test hypotheses from confirmed evidence and cite official framework/OWASP sources.


## 2026-12-05 CWE Intelligence implementation follow-up

- The latest verified Core CI run for commit \`8490688958a0527af96db8fb97cdcfd0819d6bc8\` passed quality, PostgreSQL schema downgrade/re-upgrade, fuzz-smoke, Windows installer/launcher checks, and container builds. GUI build/publish jobs remained intentionally skipped.
- Added an initial deterministic CWE triage service. It strictly normalizes explicit CWE identifiers, links supported identifiers to existing reviewed KB articles, and derives a small set of high-specificity CWE candidates from scanner title/description/template/tag wording (CSRF, IDOR/BOLA, SQL injection, XSS, SSRF, path traversal, and authentication bypass).
- Planner output distinguishes explicit scanner CWE identifiers from wording-derived candidates. Inferred candidates are explicitly unconfirmed, carry candidate-specific evidence gaps and non-destructive validation guidance, and add relevant KB references to host follow-up recommendations. Unsupported identifiers retain the general CWE mapping article without inventing a topic article.
- This is a partial implementation only. A provenance refinement now retains scanner source, source finding ID, host, port, matched URL, and matched text field for each wording-derived candidate; these candidates are labelled low confidence. Provenance is still transient Planner context, not a durable Evidence association. CWE hypotheses are not yet persisted as first-class records; there is no CWE catalog/version synchronization, broad technology/component-aware search, source-code/configuration/protocol analysis, alternative-explanation model, domain-wide evidence association, or diagnostic-confirmation lifecycle. CVE applicability remains a separate workflow. Do not mark the CWE Intelligence roadmap items complete.
- Regression tests cover strict identifier normalization, curated KB links, wording-derived candidates, explicit-vs-inferred distinction, missing evidence, Planner integration, and the non-confirmed recommendation state. The follow-up provenance refinement described below requires its own CI run before it can be described as verified.


## 2026-12-05 CWE provenance refinement and GUI reference update

- Added per-finding provenance to deterministic wording-derived CWE hypotheses: scanner source, scanner record ID where available, host, port, matched URL, and matching finding field.
- Low confidence is explicit for scanner-text-derived candidates. Multiple findings mapping to the same CWE retain their separate provenance entries rather than silently collapsing to the first source record.
- Planner output exposes the provenance alongside the CWE candidate and continues to require focused evidence before confirmation. Host correlation tests ensure unrelated-host findings do not leak into the recommendation.
- The provenance is descriptive context only; it is not yet a durable Evidence object, component identity, or persistent CWE hypothesis record.
- Added Sliver GUI as a secondary interaction/workspace reference in the GUI design specification and Roadmap. Open WebUI remains the graphite visual-language reference; Sliver informs operational workspaces, session views, contextual panels, terminal workflows, and command-palette navigation. No Sliver assets or implementation are copied.


- Authorization CWE refinement: deterministic wording indicators now separate missing authorization (CWE-862), incorrect authorization (CWE-863), and user-controlled object-key authorization bypass (CWE-639). The rules retain per-finding provenance, low confidence, and class-specific evidence requirements. The authorization KB article now documents the distinctions and cites the corresponding MITRE entries. Generic authorization wording intentionally does not create a specific CWE hypothesis. This is still scanner-text triage, not source-code analysis or durable CWE hypothesis storage.


## 2026-12-05 Persistent CWE hypothesis foundation

- Added PostgreSQL migration `0008_cwe_hypotheses` with engagement/finding-scoped CWE hypothesis records and append-only lifecycle events.
- Added API create/list/update/history endpoints and storage operations.
- Records retain CWE ID/name, optional CWE List version, mapping source, rationale, confidence, evidence references, missing evidence, validation guidance, creator, and timestamps.
- CWE hypothesis status is independent of Finding status. Validation requires high confidence and at least one evidence reference; the linked Finding is not automatically marked confirmed.
- This is a persistent manual/API foundation only. Scanner CWE IDs and wording-derived Planner hypotheses are not yet automatically materialized into these records. Evidence references are currently caller-supplied identifiers and are not yet foreign-key validated against task artifacts or other Evidence objects.
- Remaining work includes automatic hypothesis materialization, evidence-reference resolution, taxonomy version/catalog synchronization, component/technology-aware and multi-domain CWE discovery, alternative-explanation tracking, and stronger validation workflows. Do not mark CWE Intelligence complete.


## 2026-12-05 automatic CWE hypothesis materialization

- Engagement-linked report ingestion now materializes persistent CWE proposals from explicit scanner CWE identifiers and the current deterministic finding-text rules.
- Proposals are linked to canonical engagement findings, include report/finding provenance, and are inserted idempotently across repeated imports. Explicit scanner classification wins over a duplicate inferred mapping.
- Automatic proposals are always low confidence and proposed; they do not alter Finding lifecycle state. Unknown scanner CWE IDs are retained with a clearly non-canonical placeholder label rather than an invented official name.
- Validation remains incomplete: report/finding references are provenance pointers, not foreign-key-validated immutable Evidence objects. Full CWE catalog/version intelligence and component-aware/multi-domain discovery remain unimplemented.


- CWE hypothesis validation now resolves each supplied evidence reference to a persisted immutable task artifact in the same engagement. The canonical reference format is `task-artifact:<task_id>:<artifact_id>`; storage verifies task/engagement ownership, SHA-256 content integrity, and byte length. Report/finding provenance references cannot be used as validation proof. The API and storage tests now exercise a real artifact-backed validation path and reject cross-engagement evidence. This does not complete the broader Evidence model or CWE Intelligence discovery requirements.


## 2026-12-05 CWE rule coverage expansion

- Extended deterministic scanner-text CWE hypotheses with narrowly worded rules for command injection, SSTI, XXE, unrestricted file upload, open redirect, session fixation/expiration, sensitive information exposure, error-message disclosure, missing authentication for critical functions, hard-coded/insufficiently protected credentials, and permissive cross-domain security policies with untrusted domains.
- Mapped rules only to existing reviewed KB article IDs where a matching article exists; otherwise retained the general CWE mapping reference.
- Added regression coverage for all added families, provenance retention, low-confidence status, focused evidence gaps, and rejection of generic security-review wording.
- These are candidate-generation heuristics over scanner finding text, not source-code analysis, configuration parsing, component/version intelligence, or confirmation of a weakness. Do not mark CWE Intelligence complete.


- Mapping review correction: CWE-942 now targets permissive cross-domain security policies that include untrusted domains, consistent with the MITRE definition. Generic CORS wording alone no longer maps to CWE-942; a regression test protects this distinction. See MITRE's [CWE-942 definition](https://cwe.mitre.org/data/definitions/942.html).

- Credential mapping precision: explicit plaintext-password-storage indicators now map to CWE-256, while CWE-522 is reserved for broader insufficient protection/insecure transport of credentials. This follows the MITRE relationship in which CWE-256 is a more specific child of CWE-522; regression coverage keeps the two cases distinct. [MITRE CWE-256](https://cwe.mitre.org/data/definitions/256.html).


## 2026-12-05 structured CWE component context

- CWE hypotheses now preserve structured component identity extracted from explicit scanner fields: package/component name, installed version, ecosystem, PURL, CPE, and artifact/location context.
- Package URL fields are parsed conservatively to fill missing package name, ecosystem, and version; free-form finding prose is not treated as authoritative component inventory.
- Component context is stored with each persistent hypothesis and returned by the API. It is contextual evidence only: it does not raise confidence, validate a hypothesis, or establish that a component is affected by a CWE/CVE.
- Initial coverage uses fields already present in Trivy and Grype normalized findings, plus explicit artifact paths where parsers provide them. Broader service fingerprint correlation, source-code symbol/configuration analysis, version-range applicability, catalog synchronization, and multi-domain component discovery remain open.


## 2026-12-05 deterministic Planner integration for persisted CWE hypotheses

- Host-level follow-up planning now loads engagement-scoped CWE hypothesis records and matches them to normalized findings using the canonical finding identity.
- Recommendations retain the stored CWE identifier, mapping source, status, confidence, component context, missing evidence, and validation guidance. The Planner does not upgrade persisted confidence/status and does not treat CWE classification as proof of exploitability.
- This enriches existing host-level deterministic recommendations. It does not yet generate domain-specific commands for every CWE evidence gap, and it does not replace the need for dedicated web/API, source-code, endpoint, AD, network, cloud, container, database, and IoT planners.


## 2026-12-05 SARIF source-code provenance enrichment

- The SARIF 2.1.0 parser now merges rule-level and result-level tags, extracts CWE/CVE identifiers from both rule metadata and result text, and retains rule descriptions plus security-severity metadata.
- Physical source locations preserve URI, start/end line and column, and bounded source snippets. Related locations and SARIF fingerprints are retained as structured finding provenance with per-list/item bounds.
- Existing canonical finding fields remain stable: `matched_at` continues to hold the artifact URI, while precise code coordinates are stored in the structured SARIF metadata. This avoids changing finding identity semantics for existing imports.
- This improves SAST evidence provenance and CWE hypothesis context; it is not source-code semantic analysis and does not independently confirm a weakness. Cross-run fingerprint correlation, source artifact retrieval, code-flow interpretation, and rule-specific CWE reasoning remain open.


## 2026-12-05 deterministic source/configuration analysis foundation

- Added non-executing Python AST analysis for shell command execution, dynamic eval/exec, unsafe pickle/YAML deserialization, XML parser usage requiring entity-resolution review, literal credential assignments, Django DEBUG=True, and wildcard ALLOWED_HOSTS (CWE-16 configuration misconfiguration).
- Added a line-oriented dotenv/INI/config analyzer for literal credential-like settings, debug mode, and wildcard allowed-host configuration. Secret values are never copied into Finding descriptions or raw evidence.
- Findings carry CWE identifiers, file/line/column provenance, low confidence, proposed status, and candidate-specific validation guidance. They enter standard ScanInput/ParseResult ingestion via the explicit source_code format and are eligible for existing report ingestion and CWE hypothesis materialization.
- This is initial indicator-based triage, not semantic taint analysis, complete Django hardening analysis, or proof of exploitability. Dataflow, interprocedural analysis, framework-specific route/authentication analysis, broader formats, false-positive triage, and source artifact persistence remain open.


## 2026-12-05 source-analysis data-flow and Django follow-up

- Extended the Python analyzer with a conservative intraprocedural taint pass. Common Django/DRF request-derived values are tracked through local assignments and checked at selected shell execution, eval/exec, SQL execution, and redirect sinks.
- Parameterized SQL calls with a distinct parameter argument are excluded from the SQL sink rule. The analyzer does not claim every dynamic SQL expression is exploitable.
- Added Django-oriented indicators for csrf_exempt and disabled Secure attributes on session/CSRF cookies, while retaining DEBUG, ALLOWED_HOSTS, and credential checks.
- Added regression tests for request-to-sink traces, parameterized SQL, Django indicators, and secret redaction.
- Known limits: no interprocedural or whole-program flow, import/alias resolution, full sanitizer model, path-sensitive branch reasoning, route/authentication semantic analysis, or complete YAML/TOML/Docker/Kubernetes/Nginx parsing. Findings remain low-confidence proposals.


## 2026-12-05 bounded interprocedural Python source analysis

- Added bounded same-module function summaries for simple positional arguments and returned values. Summary propagation iterates until no new tainted parameter/return facts are discovered or the module-size-derived pass bound is reached.
- Added regression tests for request-derived values passed to a helper that reaches a shell sink, and for tainted values returned by a helper and consumed by a caller-side shell sink.
- The analysis remains non-executing and conservative. It does not resolve cross-module calls/import aliases, reliably bind keyword-only or complex argument forms, model recursion/path conditions precisely, or understand framework-specific sanitizers and authorization semantics.
- These findings remain low-confidence proposed candidates and require independent validation.


## 2026-12-05 Python interprocedural argument binding refinement

- Fixed the two new regression fixtures so their Python source strings contain actual newline escapes rather than literal backslash sequences; the previous CI failure was a test-fixture syntax error, not a production parser failure.
- Extended bounded same-module summaries to map positional-only, regular positional, and keyword-only parameters. Call-site keyword arguments now contribute parameter taint facts, and returned-value summaries consider keyword arguments as well.
- Added regression coverage for keyword-only and positional-only helper sinks.
- Remaining: `*args`/`**kwargs` expansion, robust symbol identity for nested or shadowed functions, import/alias resolution, cross-module flow, path-sensitive analysis, and context-aware sanitizers.
- CI for the new commit must complete before this refinement is considered validated.


## 2026-12-05 Python import alias resolution

- Added AST-only normalization for direct module imports and from-import aliases; no target module is imported or executed.
- Canonical names are used by the source/sink checks, including shell execution, redirect, deserialization, YAML, and XML checks.
- Added regression coverage for aliased `subprocess` module imports, aliased Django redirect imports, and direct `subprocess.run` function aliases.
- Remaining: dynamic imports, reassignment-based callable aliases, wildcard imports, package re-exports, cross-module resolution, and nested-scope symbol identity.
- CI must complete before this refinement is considered validated.


## 2026-12-05 Python import-alias propagation correction

- Applied the AST-derived direct-import alias map to the expression visitor as well as request-source checks, interprocedural call summaries, and top-level deserialization checks. This closes a propagation gap where aliased callables could be canonicalized in one pass but missed when recording tainted call arguments or recognizing sinks.
- Added regression coverage for aliased `subprocess.run` flowing through a same-module helper and an aliased Django redirect receiving a locally assigned request-derived destination.
- Fixed the Ruff E501 violation in the `csrf_exempt` decorator check without changing its candidate semantics.
- Direct imports only remain supported; reassignment-based aliases, wildcard imports, re-exports, nested-scope identity, and cross-module dataflow remain limitations. Findings remain low-confidence proposals.


## 2026-12-05 Django URL routing context foundation

- Added a static AST route index for literal urlpatterns assignments, path()/re_path(), direct function views, class-based as_view() references, and inline list/tuple include() patterns.
- Resolved route patterns are attached to findings within the corresponding same-file view definition as django_route_context provenance metadata. Module/string includes are retained as unresolved prefixes; the analyzer does not import URLconfs or execute application code.
- Expanded CWE-352 review candidates to recognize class-based views wrapped with method_decorator(csrf_exempt, name="dispatch").
- Added regression coverage for function-based views, class-based views, and nested inline includes.
- Limitations: no cross-module URL/view resolution, imported URLconf expansion, dynamic route evaluation, DRF router/ViewSet action mapping, namespace/app_name resolution, or proof that a route is reachable in the deployed application. Findings remain low-confidence proposals.


## 2026-12-05 Django routing context hardening

- Canonicalized direct import aliases for Django URL helpers and view references.
- Added bounded resolution of same-module URL-pattern variables used by include(), while avoiding imports and execution.
- Corrected class-based view context propagation so findings located inside methods inherit the enclosing routed class's URL patterns.
- Added regression tests for variable-backed nested include patterns, aliased path/CSRF decorators, and method-level CSRF route context.
- Dynamic patterns, cross-module resolution, DRF router/action mapping, and proof of deployed reachability remain unsupported.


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
- This is not IDOR detection and does not infer CWE-639 from a lookup or infer safety from an ownership-looking filter. It does not yet resolve positional lookup values, chained/queryset aliases, related-object ownership, nested serializers, manager/queryset overrides, cross-module model behavior, or compare the authenticated principal with the requested object owner.



## 2026-12-05 Django object lookup precision refinement

- Narrowed object-lookup context to recognized Django ORM manager/default-manager `.get()` calls, `get_queryset().get()`, Django `get_object_or_404()`, and generic-view `get_object()` methods.
- Unrelated mapping, request-data, and dictionary `.get()` calls are no longer recorded as object lookups. Direct-import aliases for `get_object_or_404` retain their canonical Django identity.
- Corrected the existing regression expectation to preserve the qualified ORM call name and added coverage for aliased shortcuts and unrelated `.get()` calls.
- This remains coarse view-level context. Same-method, single-assignment queryset aliases and common queryset chains are followed, but positional lookup values, cross-method/reassigned/dynamic aliases, exact request-to-object identifier flow, and whether the authenticated principal is compared with the object's owner remain unresolved. No CWE-639 verdict is inferred.

## 2026-12-05 PoC generation architecture clarification

- Documentation review confirmed that the Roadmap already described a unified PoC lifecycle for CVE-linked and CWE-only findings, but Milestone 3 and the PoC Engineering contract did not make the two generation tracks explicit enough. The Roadmap now states that CVE-driven and CWE-driven PoC generation are equal first-class paths behind one shared PoC Generation & Execution Engine.
- **Historical implementation status (2026-12-05; superseded by the 2026-12-17 audit):** At that time APTT had limited CVE PoC reference discovery and persistent CWE hypothesis/intelligence foundations. The repository has since added PoC identity/revision persistence and non-executing static validation. It still does not implement source retrieval/review, target-specific CVE/CWE generation, applicability analysis, unified execution, or runtime validation. Existing GitHub PoC discovery is CVE-query-oriented and does not establish that a repository is safe, applicable, or functional.
- **Required CVE-driven path:** derive context from a specific CVE, affected product/build/version, vendor advisory, CPE/backport applicability, exploit preconditions, and relevant evidence; retain CWE links only when supported by evidence.
- **Required CWE-driven path:** derive context from a CWE hypothesis/finding and concrete weakness evidence, including affected component/technology, route/endpoint/protocol/source/configuration context, controlled input, trust boundary, principal/authorization model, and preconditions. CWE-only generation must work without an associated CVE. A CWE label alone must not be treated as sufficient target-specific exploit context; unresolved assumptions must remain explicit and trigger focused evidence requests where needed.
- **Shared lifecycle requirement:** both tracks must use the same versioned artifact, provenance, usage guide, static review, execution, runtime validation, failure diagnosis, repair, retest, and Evidence linkage contracts. Generation must remain separate from execution; generated/imported/operator-authored PoCs use the same execution policy boundary. No generated or imported PoC is executed implicitly.
- These generation and execution requirements remain Roadmap targets. The initial identity/revision/static-validation slice is implemented, but neither generation track nor the unified execution engine should be reported as complete until Core services, persistence, client/API parity where applicable, negative/boundary tests, and CI evidence exist.

## 2026-12-05 Django object-access context refinement

- Django route-mapped source findings now retain structured object-lookup identifier fields for recognized ORM manager lookups and get_object_or_404 calls (including pk, id, slug, UUID and conventional custom *_id/*_uuid/*_key/*_slug keys).
- Queryset filter()/exclude() keyword fields are retained separately from lookup keys. Ownership-looking fields are now recorded only in recognized queryset/object-lookup calls, rather than from arbitrary unrelated keyword arguments.
- The recognizer includes Django _base_manager in addition to .objects, ._default_manager, and direct get_queryset().get() forms. The data remains coarse view-level context and is not an IDOR/CWE-639 verdict.
- Same-method, single-assignment queryset aliases and common queryset method chains are now followed conservatively; cross-method aliases, reassignment, and dynamic queryset construction remain unresolved. Other gaps include positional/dynamic lookup arguments, get_object() implementation inspection, DRF lookup_field/lookup_url_kwarg, serializer relation traversal, custom object-permission semantics, and proving that a queryset ownership predicate is bound to the authenticated principal and applied to the exact retrieved object.
- Regression tests cover identifier-key extraction, queryset filter fields, ownership-field precision, and the existing unrelated .get() exclusions. This slice requires its own CI run before it is considered verified.


## 2026-12-05 DRF object lookup metadata

- Route-mapped DRF class views now expose statically declared lookup_field, lookup_url_kwarg, and serializer_class in a separate drf_object_access_context metadata block. @action(detail=True) methods are also retained as detail_actions; calls to self.get_object() remain visible in the general Django object-access context.
- This is metadata extraction only. It does not resolve router-generated routes, inherited/dynamic settings, serializer field relation graphs, custom get_object() semantics, or prove object-level authorization. It must not be used alone to claim or dismiss CWE-639.
- Added regression coverage for custom lookup key/URL kwarg, serializer class, detail action and get_object() context. CI is required to validate this slice.


## 2026-12-06 Django ownership-filter expression metadata

- Extended route-mapped Django object-access context to retain safe ownership-filter expression paths for recognized ownership fields, including common *_id variants.
- Only simple AST name/attribute paths are serialized (for example, owner=self.request.user and account_id=self.request.account_id). Calls, subscripts, computed expressions, and literal values are intentionally excluded so source literals and potentially sensitive values are not copied into metadata.
- Ownership field names and expression paths remain indicators, not authorization proofs. The analyzer does not establish that the referenced principal is authenticated, that the filter is applied to the exact object returned, or that custom managers/permissions preserve the restriction.
- Updated regression coverage to check owner and account_id paths and to ensure a literal tenant value is not serialized. CI validation is pending.


## 2026-12-06 Tauri desktop architecture decision

- The selected target GUI stack is Tauri 2 + React + TypeScript. Python remains the authoritative APTT Core; no Core rewrite to Rust/TypeScript is planned.
- The existing PySide6 shell is still the only implemented desktop GUI and is explicitly transitional. It must remain available until Tauri reaches workflow parity and migration acceptance; no GUI build was triggered as part of this decision.
- The target design specifies a managed Python sidecar over versioned local IPC, with no mandatory loopback HTTP listener for local GUI operation. The existing local API remains optional for external/remote clients.
- The target desktop installer must manage the PostgreSQL-only local runtime and Worker automatically, bundle/provision Python dependencies, and avoid requiring users to install or manually operate Docker, Python, Node.js, or a browser.
- Windows signed installer, Kali/Debian packages, macOS signed/notarized distribution, secure Tauri capabilities, update/rollback, data preservation, and full lifecycle tests are roadmap requirements only. None are implemented by this architecture decision.
- The GUI design specification now names Tauri 2 + React + TypeScript as the target presentation stack while retaining the approved graphite design system and Sliver GUI as a UX reference only.


## 2026-12-06 Django object-access method separation

- Added per-method django_object_access_methods metadata alongside the existing aggregate django_object_access_context. Each method record separates queryset filters, ownership expressions, object lookup fields/expressions, calls to get_queryset(), object-permission checks, and whether a method returns a queryset.
- Literal route parameters from same-file Django path() patterns are retained per method. Simple lookup value paths are compared with those route parameters (for example, id=invoice_id); computed/subscript expressions are deliberately not serialized.
- This prevents consumers from treating an owner filter found in one class method as if it necessarily constrained a direct lookup in another method. A custom get_object() record can show that it calls get_queryset() and check_object_permissions(), but this is still static context, not proof that the returned object is correctly authorized.
- Added regression coverage for unrelated get_queryset() and direct get() methods, custom get_object() with queryset and permission-check calls, and route-parameter mapping.
- No CWE-639 verdict is inferred. Serializer relation traversal, inherited/dynamic queryset semantics, custom permission internals, cross-module resolution, and complete request-to-object/principal-to-owner dataflow remain open. CI validation is pending.


## 2026-12-06 DRF serializer and object-permission context

- Added static, same-module resolution for a routed DRF view's declared serializer_class. The analyzer records serializer fields constructed with recognized relation fields (PrimaryKeyRelatedField, SlugRelatedField, HyperlinkedRelatedField and related base classes), literal source/slug_field/to_field options, boolean many/read_only/write_only flags, and declared queryset presence without serializing queryset expressions or values.
- Local nested serializer declarations are linked by class name; imported/external serializers remain explicitly unresolved. This is field metadata only: a relation field or queryset does not prove that the relation is tenant-scoped or that writes are authorized.
- For permission classes declared in class-level or @action-level permission_classes, the analyzer resolves same-module class definitions and records whether has_object_permission() is present plus simple path-only comparison expressions (for example obj.owner_id == request.user.id). Imported/external classes remain unresolved. It does not evaluate conditions or prove the permission is invoked, complete, correctly inherited, or effective.
- Added regression coverage for PrimaryKeyRelatedField, SlugRelatedField, nested serializers, local object-permission comparison metadata, and explicit unresolved external serializer/permission references.
- This remains contextual evidence, not CWE-639 detection or a security verdict. Cross-module/inherited/dynamic serializer graphs, serializer field mutation/metaclasses, permission inheritance and control-flow semantics, get_object()/serializer write-path binding, and principal-to-object authorization proof remain open. CI validation is pending.


## 2026-12-06 DRF metadata resolution regression correction

- The first CI run for the serializer/object-permission metadata slice exposed two regression-test expectation mismatches: Python comparison operators were serialized as AST class names, and imported serializer/permission references were shortened before unresolved reporting.
- Comparison metadata now uses readable operator tokens (for example == and !=). Unresolved imported references retain their fully qualified module path so consumers can identify the dependency that could not be inspected.
- This is a correctness/metadata fix, not a change to the security interpretation. Same-module resolution remains bounded to the current source file.


## 2026-12-06 DRF action-specific metadata

- Added drf_action_context records keyed by the actual ViewSet action method. The static record preserves detail, HTTP methods, URL path/name, and method-specific permission, authentication, and serializer overrides when expressed as literal decorator arguments.
- Action serializer declarations are also included in the existing serializer-resolution pass; action permission/authentication declarations remain available in the existing aggregate compatibility metadata.
- This remains syntax-level metadata. It does not resolve router-generated URL patterns, dynamic decorator arguments, inherited action definitions, runtime settings defaults, or prove that an override is effective at runtime.


## 2026-12-06 DRF object-access evidence chain

Added `drf_object_access_chain` as a method/action-specific correlation layer over the existing same-module Django route, object lookup, DRF action, serializer, and permission metadata. Each chain records route patterns and parameters, object lookup methods/expressions, route-parameter matches, effective statically declared action/class serializer, relation fields, writable relation candidates (read-only relations are excluded), and action/class permission declarations with their local-resolution state.

The chain distinguishes `static_context_linked` from `insufficient_evidence`; it does not label a chain vulnerable or secure. It records coverage gaps for missing lookup-to-route binding, absent serializer or permission declarations, unresolved external dependencies, and a locally declared permission class without a local `has_object_permission()` method. A detected comparison in `has_object_permission()` remains source context only and is not interpreted as a complete or correctly enforced authorization check.

Regression coverage includes a detail action linked to a route parameter, writable versus read-only serializer relations, unresolved imported permissions, permission classes without local object-permission methods, and lookups whose values do not match route parameters.

This is a bounded same-file static correlation step, not completion of CWE-639 across Django/DRF. Cross-module and inherited declarations, router-generated routes, dynamic serializer/permission selection, runtime queryset semantics, indirect identifier flows, and proof of authorization behavior remain open.


## 2026-12-06 CWE-639 channel coverage decision

The accepted CWE-639 scope is explicitly **Whitebox + Blackbox + Hybrid**, not source analysis alone. The roadmap now defines the acceptance criteria for all three channels and their common CWE Intelligence evidence lifecycle.

Implementation status at this audit point:

- **Whitebox:** partial. The Python AST analyzer records Django/DRF route, object lookup, serializer relation, action, and permission context. The latest `drf_object_access_chain` is same-file/static and reports evidence gaps; it does not prove effective authorization or complete CWE-639 coverage.
- **Blackbox:** not implemented as a CWE-639 capability. Existing scanner parsers and the initial Nmap execution service do not constitute an object-level authorization tester for arbitrary running web applications/APIs. No framework-neutral endpoint/object model, paired-identity comparison workflow, or protected-object side-effect verification has been established.
- **Hybrid:** not implemented. No service currently correlates dynamic object-access evidence with source-level Django/DRF chains while preserving each channel's provenance.
- **CWE Intelligence integration:** the repository has a partial persistent CWE hypothesis lifecycle and scanner-report materialization, but the new source-analysis chain and future dynamic authorization observations are not yet integrated as a complete, validated CWE-639 workflow.

Do not mark CWE-639 complete until regression coverage includes secure and vulnerable read/update/delete/link/bulk/nested/tenant scenarios, multiple identities or an explicit missing-ground-truth state, response and side-effect verification, framework-independent Blackbox targets, static-only and dynamic-only engagements, and Hybrid corroboration/conflict cases. HTTP status codes or response differences alone must not validate an IDOR hypothesis.

## 2026-12-06 scanner-first analysis decision — no standalone SAST requirement

The product direction is scanner-first and intelligence-centric. APTT is **not** expected to build or maintain a full first-party SAST, DAST, SCA, secrets, or IaC scanner. Mature external tools are the primary detection engines; APTT's responsibility is to integrate their outputs, preserve evidence/provenance, correlate findings, assess CWE/CVE hypotheses, identify missing evidence, and coordinate follow-up work.

- Existing integrations already parse SARIF 2.1.0, Trivy JSON, Grype JSON, OSV-Scanner JSON, ZAP XML, Burp Suite XML, Nuclei output, Nessus XML, OpenVAS XML, and other network/web scanner formats. This is the preferred growth path: broaden tested import coverage and preserve each format's security-relevant metadata rather than duplicating scanner algorithms.
- The Python/Django AST implementation is retained as an optional bounded source-context/enrichment utility and for compatibility with existing imports/tests. It is not a standalone SAST product, does not define the White-box profile, and is not a prerequisite for CWE or CVE Intelligence.
- Freeze feature expansion of `src/vre/input/source_analysis.py` toward whole-program/interprocedural/multi-language SAST. Permit correctness fixes, security fixes, bounded context extraction needed to correlate imported findings, and maintenance of existing behavior. Do not spend roadmap capacity attempting parity with CodeQL, Semgrep, or other specialist scanners.
- CWE Intelligence accepts CWE IDs and rule metadata from scanners, but also works with DAST/runtime evidence, network/configuration observations, manual findings, and other normalized evidence. It must not depend on SAST being installed or run.
- CVE Intelligence primarily relies on SBOM/SCA and component/version evidence plus vendor/NVD/KEV/advisory correlation. Scanner-provided CVE IDs are leads to validate, not proof of affected deployment. CVE and CWE lifecycles remain separate.
- White-box assessments consume available source/configuration/SBOM/scanner artifacts; Black-box assessments can operate entirely from external observations and DAST/network evidence; Hybrid correlates independently sourced evidence. None of these profiles implies an APTT-owned SAST/DAST engine.

Next implementation focus: strengthen SCA/SBOM component inventory ingestion (CycloneDX and SPDX) and cross-source CWE/CVE correlation. SARIF code-flow provenance import is now implemented. Do not add a new source-analysis rule family as a substitute for these integrations.


## 2026-12-06 SARIF code-flow provenance import

- Extended the existing SARIF 2.1.0 importer to preserve bounded `codeFlows` / `threadFlows` evidence, including ordered physical locations, per-step messages, execution order, nesting level, importance, and source/sink kinds.
- Added strict collection bounds (10 code flows, 10 thread flows per code flow, 100 locations per thread flow), bounded text fields, and defensive handling of malformed entries. Arbitrary SARIF `state` payloads are intentionally not copied into normalized findings.
- Added regression coverage for source-to-sink path preservation, malformed code-flow entries, and collection limits. This enriches evidence imported from tools such as CodeQL; it does not add a first-party SAST engine or infer a vulnerability independently of the scanner's finding.
- Next priority is to attach imported component/advisory records to persistent Engagement assets and evidence, then let Core Planner schedule missing component identity, version, backport, and runtime-validation evidence. This is orchestration/correlation work, not a first-party SCA scanner.


## 2026-12-06 CycloneDX and SPDX component inventory import

- Added a normalized `ComponentFingerprint` distinct from `Finding`, and carried component inventories in both `ParseResult` and `ResearchReport` models. This keeps SBOM package records from being misrepresented as vulnerabilities.
- Added explicit and automatic parser dispatch for CycloneDX JSON and SPDX 2.2/2.3 JSON.
- CycloneDX import handles BOM metadata root component, nested components, PURL/CPE, supplier, group, scope, licenses, hashes, external references, and top-level dependency edges. It accepts known 1.3–1.7 shapes and reports best-effort parsing for other declared versions.
- SPDX import handles package IDs, version, supplier, PURL/CPE external references, declared/concluded licenses, checksums, download references, and `DEPENDS_ON` relationships. Unknown SPDX versions produce a best-effort warning rather than fabricated compatibility.
- Traversal is bounded (10,000 package/component records; CycloneDX nesting depth 20; bounded relationship, reference, license, and hash collections). Unsupported or malformed documents are rejected; empty inventories are explicit warnings.
- Regression tests cover both formats, automatic detection, normalized package identity and dependency edges, distinction from vulnerability findings, source artifact provenance, report-model serialization, and invalid input.
- This is component inventory ingestion, not an SCA scanner and not CVE confirmation. Next work is to connect imported components to persistent asset/evidence records and CVE applicability correlation without treating package presence alone as proof of affected status.


### SBOM report-path integration follow-up

- API `/v1/analyze` now returns normalized components and stores them in report history through the existing JSON report payload; `GET /v1/reports/{id}` restores them through `ResearchReport`.
- CLI `aptt analyze` accepts explicit CycloneDX/SPDX formats, auto-detects both, includes the original input SHA-256, emits components in JSON, and renders a readable component inventory in text output.
- The Worker report constructor also preserves the component collection, so normalized tool output is not silently discarded when a future execution adapter returns SBOM data.
- Report comparison now includes component inventory and treats PURL version changes as a changed component under the stable package identity.
- No separate database migration is needed for report persistence because complete report bodies are stored as versioned JSON; legacy reports deserialize with an empty component collection.
- Regression tests cover API return/history round-trip, worker report persistence, CLI parse model/report serialization, and before/after component version comparison.


### SBOM-to-CVE Intelligence correlation (initial CPE path)

- Added `ComponentResearch` records to reports, keeping CVE candidates linked to the exact imported component rather than attaching package vulnerabilities to unrelated network services.
- `research_components` deduplicates CPE lookups across components, uses the existing NVD CPE client and query budget, and records completed/partial/failed/deferred/not-attempted states per component.
- CPE-derived NVD candidates retain unknown applicability unless the available evidence actually supports a stronger conclusion. A CPE lookup hit is a research candidate, not confirmation that the deployed package is vulnerable.
- PURL-only components are preserved and queried through OSV.dev when their PURL type and exact version are supported. OSV advisories remain distinct from NVD CVE candidates; distro-specific package PURLs are deferred for vendor/backport-aware correlation. This is a data-source integration, not an APTT-owned SCA scanner.
- API, CLI, Worker report construction, report persistence, and report comparison now carry component research results. CLI text output shows candidate CVEs with applicability/confidence rather than presenting them as confirmed vulnerabilities.
- Regression tests cover deduplicated CPE queries, PURL-only evidence gaps, NVD source failure, and preservation of unknown applicability.


### SBOM-to-OSV ecosystem advisory correlation

- Added an OSV.dev query adapter using the documented POST `/v1/query` package-PURL/version contract, shared retry handling, bounded response parsing, and the existing source-cache interface. Normalization preserves both version-range events and explicit affected-version lists.
- PURL-backed components with exact versions are queried independently of NVD CPE lookups. Identical PURL/version queries are deduplicated and bounded by a configurable per-analysis limit.
- OSV records are preserved as `ComponentAdvisory` objects with OSV ID, aliases (including CVE/GHSA identifiers), summary/details, timestamps, references, affected-range event summaries, and the queried version. They are not silently converted into CVE findings; CVE Intelligence and OSV advisory identity remain distinct.
- Component research records separate NVD CPE and OSV lookup states. API/report persistence, comparison, and CLI text output carry the advisory results.
- At the time of this initial integration, distro package PURLs (`deb`, `apk`, `rpm`) were deliberately skipped by the generic PURL path. This historical limitation was subsequently closed for supported identities by the distro-aware OSV query path documented below; vendor backport/build provenance and unsupported release mappings remain explicit evidence gaps.
- Regression tests cover POST request shape, versioned and versionless PURLs, malformed responses, duplicate component identities, unsupported distro packages, source failure, and report rendering. This remains advisory-data integration, not an APTT-owned SCA scanner.



## 2026-12-06 persistent SBOM component assets and advisory evidence

- Added `software_component` to the shared Asset Registry with a PostgreSQL check-constraint migration. Existing host/service asset types and their canonicalization remain unchanged.
- Saving an Engagement-linked CycloneDX/SPDX report now upserts each normalized component into the Project asset identity registry and links it to the Engagement. The observation is append-only and records parser identity, report reference, timestamp, normalized component metadata, and the correlated `ComponentResearch` snapshot.
- Component observations retain PURL/CPE, ecosystem, package version, supplier, hashes, licenses, dependency references, and the component-specific NVD/OSV research status. OSV advisory IDs and aliases remain advisory metadata and are not rewritten as confirmed CVE findings.
- Repeated reports for the same package identity append observations to the same component asset; version changes produce distinct identities. PURL-less identities include ecosystem (or source format) and version to avoid merging same-name packages from different ecosystems. Oversized identity strings are reduced to a SHA-256 identity key while the original component data remains in the observation.
- Existing engagement-scoped Asset API list/detail/observation endpoints expose these component assets without introducing a second inventory API. Project isolation and Engagement association constraints remain enforced by the existing composite foreign keys.
- Regression tests cover component/advisory persistence, report provenance, repeated-import history, version changes, cross-Engagement visibility, ecosystem separation, and bounded identity handling. PostgreSQL migration upgrade/downgrade/re-upgrade is covered by the schema CI job.
- This is persistent inventory/evidence integration, not an SCA scanner. Remaining work includes richer component-to-runtime/service/host correlation, reviewed cross-Engagement component matching, vendor backport/build applicability evidence, raw SBOM artifact retention/retrieval, and Planner actions driven by component evidence gaps.



## 2026-12-06 SBOM evidence-gap planning

- The deterministic follow-up planner now consumes normalized `ComponentResearch` records from API analysis and emits a separate component-review recommendation for each distinct package identity.
- Recommendations distinguish missing exact versions/PURL/CPE identity, incomplete NVD CPE lookup, incomplete/deferred OSV lookup, OSV advisory matches and aliases, unresolved CVE applicability, and completed lookups with no returned advisory.
- A completed lookup with no candidates is explicitly not treated as proof of absence. Advisory matches trigger follow-up for runtime/deployment mapping, exact vendor build/revision, and distribution backport/patch evidence.
- Component recommendations are keyed by PURL (or ecosystem/name/version fallback), deduplicated within the analysis, and include ecosystem in the display target. They remain non-executable operator guidance; no host command is fabricated and no component is assigned to a host without explicit correlation.
- The component follow-up objective is now explicitly pentest-oriented: establish evidence-backed deployment attribution, determine exact-build vulnerability applicability, and identify an exposed entry point for validation. It does not create patching or remediation tasks.
- Added the first persistent relationship primitive: engagement-scoped asset-to-asset edges with typed relationships, source reference, confidence, structured evidence, and observation timestamps. Both endpoints must already be linked to the same active engagement/project; cross-engagement and self-links are rejected. API clients can create/list edges at `/v1/engagements/{engagement_id}/asset-relationships` (optional `asset_id` filter); CLI supports `aptt assets link` and `aptt assets links`. The asset CLI also accepts the `software_component` type. This is not yet automatic SBOM/runtime correlation or Attack Graph integration.
- API analysis passes component research to the Planner. Existing report persistence retains the recommendations through the report model and normal recommendation lifecycle.
- Regression tests cover advisory-driven review, aliases, missing version and failed OSV lookup, completed empty lookup semantics, deduplication, and absence of guessed host association.
- Still open: evidence-backed component-to-host/container/application correlation, assessment-to-assessment component delta analysis, vendor-specific backport evidence ingestion, and Planner task materialization from recommendations. Component history is retained to reconstruct and compare the assessed attack surface; it is not a patch-management or remediation-tracking workflow. This work does not implement an SCA scanner.

## 2026-12-06 SBOM dependency edge persistence

- save_report now resolves explicit ComponentFingerprint.dependencies references against component bom_ref/spdx_id values in the same report and persists matching edges as engagement-scoped depends_on asset relationships.
- Each edge records the parser, report reference, source and target SBOM references, declared-dependency semantics, confidence, and inference=false. Missing references and self-links are skipped rather than guessed. Duplicate edges within one report are collapsed.
- The relationship does not claim that a component is deployed in a container, installed on a host, loaded at runtime, or exposed to an attacker. It represents only the dependency relation stated by the SBOM.
- Regression coverage validates a three-node CycloneDX dependency chain, evidence provenance, unresolved-reference handling, and the absence of fabricated contains_component edges.
- This is the first automated graph materialization from imported SBOM data. OCI image identity/digest retention, raw SBOM artifact retrieval, exact image-to-component containment, runtime container-to-host correlation, Attack Graph consumption, and Planner integration remain open. No first-party SCA scanner is introduced.

## 2026-12-06 SBOM document identity and subject metadata

- Added a typed `SBOMDocumentMetadata` model distinct from `ComponentFingerprint`. CycloneDX parsing retains spec version, BOM reference, serial number, positive BOM version, metadata component name/subject reference, timestamp, and bounded tool creator names. SPDX parsing retains spec version, document SPDXID, document namespace, document name, creation timestamp, creator list, and document-level `DESCRIBES` package references.
- Subject references are preserved as native CycloneDX `bom-ref` or SPDX element IDs. They are not treated as proof that a package is contained in an image, deployed on a host, or present at runtime.
- Both CLI/API analysis report construction and Worker report construction carry the document metadata; ResearchReport model serialization preserves it. Existing reports remain compatible because the field is optional.
- Regression tests cover CycloneDX and SPDX document identity, subject extraction, SPDX creation provenance, and report round-trip serialization.
- Next: preserve the original SBOM artifact with verified SHA-256 and retrieval provenance, then parse OCI image identity/digest only from explicit supported evidence. Link a document subject to an image only when an exact immutable digest is present and validated. Never infer image identity from package names, PURLs, versions, tags alone, or document labels.

## 2026-12-06 immutable SBOM artifact persistence

- Added content-addressed original SBOM artifact persistence with SHA-256, byte length, media type, and separate report-to-artifact provenance. Identical source bytes are stored once and referenced by multiple reports.
- Raw source content is transient in parser/report models and excluded from JSON report serialization. It is persisted only when a recognized CycloneDX/SPDX document is attached to a saved report.
- Added integrity-checked retrieval and `GET /v1/reports/{report_id}/sbom`, including ETag and SHA-256 response header.
- Storage verifies raw source hash against the parser-computed report hash; retrieval rechecks byte length and digest.

## 2026-12-06 OCI reference validation

- Added strict OCI/Docker reference parsing with registry, repository, tag, and optional SHA-256 digest kept as separate values.
- Digest-only canonical identity excludes mutable tags. A tag-only reference is explicitly marked non-immutable; callers can require an explicit digest before using a reference for correlation.
- Rejects malformed/unsupported digest algorithms, non-hex or incorrect-length SHA-256 values, uppercase repository components, invalid registry authorities/ports, malformed paths, and invalid tags.
- This is a parser primitive only: no registry lookups, tag resolution, image asset persistence, or inferred SBOM-to-image links have been implemented.


### SBOM-to-OCI image digest correlation
- CycloneDX explicit image-digest properties and SPDX subject-package image-digest external references are normalized as immutable digest evidence.
- SBOM documents become engagement assets only when an image digest is explicitly declared.
- `describes_image` links are created only for exact OCI manifest reference or exact SHA-256 digest matches against imported OCI image assets.
- Tags, PURLs, package checksums, and descriptive text do not establish image identity; unmatched declarations remain unlinked.


### Kubernetes inventory ingestion
- Explicit operator-provided cluster identity is required; no context-name or API-server identity is guessed.
- Kubernetes API List/object-array snapshots normalize Nodes, Namespaces, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, ReplicaSets, Pods, Services, and EndpointSlices.
- Secret objects and unrelated kinds are excluded; environment values, volume source contents, and annotations are omitted; secret-like labels are redacted.
- Object UIDs and ownerReferences drive workload graph edges. Node scheduling uses pod spec.nodeName only.
- Service selector edges are marked as declared selector matches, not traffic confirmation; EndpointSlice targetRefs are preserved as separate runtime routing evidence.
- Runtime pod-to-OCI links require an exact immutable SHA-256 manifest reference in container status imageID; mutable requested tags do not establish image identity.
- Kubernetes import provenance uses a source SHA-256 and a deduplicated normalized content-addressed artifact.


## 2026-12-06 Kubernetes RBAC inventory

- Extended Kubernetes snapshot ingestion to normalize Role, ClusterRole, RoleBinding, ClusterRoleBinding, and ServiceAccount resources. Cluster-scoped RBAC resources do not require a namespace; namespaced Roles and RoleBindings still do.
- RBAC rules retain bounded apiGroups, resources, resourceNames, verbs, and nonResourceURLs. Bindings preserve validated roleRef and User/Group/ServiceAccount subjects. ServiceAccounts retain only automountServiceAccountToken and imagePullSecret names; token Secret objects and credential contents are not imported.
- Added distinct asset identities for RBAC roles, bindings, ServiceAccounts, and external principals, plus evidence-backed grants_role, binds_subject, and uses_service_account relationships. RoleBinding subject references are not treated as proof of authentication, token possession, effective authorization, or compromise.
- Added PostgreSQL migration 0018 and parser regression tests for cluster-scoped resources, invalid role references/subjects, and secret minimization.
- Remaining work: validate migration and full CI, add RBAC persistence/API/CLI integration tests, and derive permission/effective-access analysis only after explicit subject, namespace, resource, and verb correlation. Do not equate a Role rule or binding with a reachable privilege-escalation path.


## 2026-12-06 Kubernetes RBAC analysis

- Added deterministic grant resolution from imported Role/ClusterRole and RoleBinding/ClusterRoleBinding records to explicit User, Group, and ServiceAccount subjects.
- Added resource authorization evaluation across verb, API group, resource, resourceNames, and namespace. A RoleBinding referencing a ClusterRole remains namespace-scoped; only ClusterRoleBinding grants cluster scope. resourceNames are matched literally, not treated as wildcards.
- Added non-resource URL matching and bounded risk indicators for wildcard authorization, Secret reads, Pod creation/exec, RBAC mutation, service-account token creation, and impersonation.
- Results are analytical grant records, not confirmed vulnerabilities. The analyzer does not infer token possession, authentication, effective runtime identity, admission behavior, reachable network paths, or successful privilege escalation. Missing role objects yield no resolved grant rather than guessed access.
- Parser and storage tests cover RBAC resource normalization, secret minimization, persisted graph edges, and deterministic permission checks. CI validation is pending after lint corrections.


## 2026-12-06 Kubernetes privilege-path analysis (initial)

- Implemented `analyze_kubernetes_privilege_paths` as a deterministic pure analyzer over Kubernetes inventory and resolved RBAC grants.
- Candidate paths cover Pod creation with namespace-local ServiceAccounts, exact resourceName-aware `serviceaccounts/token` TokenRequest, existing Pod `pods/exec`, sensitive Secret reads, RBAC bind/escalate and binding mutation, and ServiceAccount/User/Group impersonation.
- Every path carries actor/target identity, source RoleBinding or ClusterRoleBinding UID, source Role/ClusterRole UID, rule index, required permission, conditions, missing evidence, and status `potential`.
- Pod token-mount evaluation honors the Pod-level override before ServiceAccount configuration. Unknown effective state is explicit; Pod exec is never equated with token access.
- No graph edge is persisted because a static candidate is a hypothesis, not a verified relationship or runtime path. No Core Planner task or confirmed finding is emitted.
- Tests cover namespace isolation, exact resourceNames, evidence provenance, Pod token-mount override/unknown behavior, Pod exec boundaries, and sensitive Secret access semantics.


## Kubernetes RBAC analysis interface (2026-12-06)

- The Kubernetes inventory import API and aptt assets import-kubernetes now return a deterministic rbac_analysis section alongside persisted inventory results.
- The analysis exposes normalized binding-to-role grants and candidate privilege paths with actor, target, binding UID, role UID, rule index, required permissions, conditions, and missing evidence.
- Candidate paths remain potential; this output does not claim successful authorization, token issuance, execution, or privilege escalation.
- Static candidates are computed before inventory persistence and are not passed to storage. The Attack Graph continues to receive only explicitly evidenced inventory relationships (for example, binding-to-role and binding-to-subject references); no candidate privilege path is persisted as a confirmed graph edge.
- Sensitive Secret access includes get, list, and watch, but only for the core API group. Workload and ServiceAccount-token candidates are likewise restricted to the core API group; RBAC mutation candidates require rbac.authorization.k8s.io or wildcard API-group grants.
- Binding mutation candidates require create, update, or patch; delete-only permissions do not create privilege-increasing candidates. Role rule mutation candidates explicitly retain Kubernetes privilege-escalation prevention caveats.
- Analysis is bounded at 100,000 normalized grants and 50,000 candidate paths; exceeding either bound raises an explicit error rather than silently truncating output.
- API and CLI regression tests verify candidate visibility and ensure static hypotheses do not increase Attack Graph relationship counts.


### Kubernetes RBAC scope and resource-name semantics — 2026-12-06

- Candidate RBAC mutation targets are now evaluated against the actual granted API resource, verb, API group, and binding scope. A RoleBinding referencing a ClusterRole still cannot mutate cluster-scoped ClusterRoles or ClusterRoleBindings.
- Role, ClusterRole, RoleBinding, and ClusterRoleBinding mutation candidates are emitted as distinct target kinds instead of inheriting the kind of the role referenced by the source binding.
- Kubernetes resourceNames behavior is operation-sensitive: it does not constrain collection create requests or deletecollection; named subresource create requests such as serviceaccounts/token and pods/exec retain exact parent-resource-name matching; named read/update/delete operations require an exact name.
- Regression tests cover namespace scope, distinct RBAC target kinds, and resourceNames behavior for ordinary create versus named subresource create.
- These remain potential capability paths. They do not prove an RBAC mutation, bypass of Kubernetes escalation checks, or successful privilege gain.


- RBAC mutation candidates now retain exact target names when update/patch/bind/escalate rules use resourceNames. Create requests remain name-unrestricted where Kubernetes authorization cannot apply resourceNames to collection creation; the analyzer does not duplicate those create candidates as name-bound operations.


### Kubernetes impersonation authorization semantics — 2026-12-06

- Legacy impersonation candidates now respect Kubernetes scope: User and Group impersonation require cluster-scoped grants; ServiceAccount impersonation remains namespace-scoped when granted by a RoleBinding.
- Exact resourceNames are retained for User, Group, and ServiceAccount impersonation targets. Omitted resourceNames remain an unknown-target candidate rather than an invented identity.
- Supports the Kubernetes authentication.k8s.io constrained-impersonation identity verbs: impersonate:user-info, impersonate:serviceaccount, impersonate:arbitrary-node, and impersonate:associated-node.
- Correlates identity grants with impersonate-on:<mode>:<verb> action grants only when the authenticated subject kind, name, and effective ServiceAccount namespace match exactly.
- Each constrained candidate retains both identity-grant and action-grant provenance (binding UID, role UID, and rule index), plus the action API group, resource, verb, namespace, and optional resource name.
- Action permissions retain their own RoleBinding/ClusterRoleBinding scope. The ServiceAccount identity RoleBinding namespace is not incorrectly copied to the target ServiceAccount namespace; the target namespace remains unknown unless independently established.
- Candidate paths remain potential. They do not prove the API server's version/ConstrainedImpersonation feature-gate state, a successful impersonation request, or an authorization decision. Kubernetes constrained impersonation action grants are not bound to a specific target identity.
- Official semantics reference: [Kubernetes User Impersonation](https://kubernetes.io/docs/reference/access-authn-authz/user-impersonation/).


- A ServiceAccount impersonation candidate with no imported ServiceAccount object retains the RoleBinding namespace instead of losing its namespace boundary; cluster-bound candidates remain explicitly unscoped by namespace.


- Collection-create RBAC candidates are emitted once with an unknown target name even when the rule also carries resourceNames; name-bound update/patch/bind/escalate candidates remain separate and exact.


- Secret-read, Pod-exec, and TokenRequest candidates now preserve resourceNames even when the target object is absent from the imported snapshot. Secret list/watch candidates explicitly require a matching metadata.name field selector when name-restricted.


### Kubernetes RBAC analysis evidence labeling — 2026-12-06

- API and CLI analysis summaries explicitly identify the result as `static_inventory_rbac`, mark the evidence level as `configuration_derived`, and state `confirmation_status=not_confirmed`.
- The response explicitly reports `planner_integration=not_connected`; exposing analysis through import responses does not imply deterministic Core Planner integration.
- Fixed constrained User/Group impersonation evaluation so exact `resourceNames` are passed into the authorization check. Previously, a name-restricted grant was rejected because the check omitted the target name.
- Corrected the RoleBinding scope regression expectation: namespace-scoped Role bind/escalate candidates remain valid, while cluster-scoped targets remain excluded.
- Regression tests cover the exact named User/Group impersonation targets and the namespace-scoped bind/escalate distinction. Full CI is pending for these changes.


### Kubernetes ephemeral-container injection analysis — 2026-12-06

- Added static detection of explicit `update`/`patch` permissions on the core API `pods/ephemeralcontainers` subresource.
- Candidate paths are limited by the actual Pod namespace and exact `resourceNames`; the analyzer does not treat ordinary Pod patch permission as ephemeral-container permission.
- Existing Pod inventory is correlated where available. If the Pod is absent, a name-restricted candidate retains the exact name and unresolved namespace rather than inventing a target object.
- Results remain `potential` configuration-derived candidates. Admission / Pod Security decisions, debug-container configuration, runtime start, namespace sharing, mounted-resource visibility, and resulting access are not inferred.
- Regression tests cover subresource-specific permission, namespace isolation, exact target names, missing Pod inventory, and API serialization without persisting a speculative Attack Graph edge.
- Semantics reference: Kubernetes documentation for [ephemeral container permissions](https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/) and [ephemeral containers](https://kubernetes.io/docs/concepts/workloads/pods/ephemeral-containers/).


### Kubernetes kubelet API proxy permission analysis — 2026-12-06

- Added a dedicated candidate for core API `get` permission on `nodes/proxy`, preserving exact `resourceNames` as Node targets and leaving unrestricted node targets explicitly unknown.
- The candidate records that `get nodes/proxy` is not read-only: Kubernetes documents that it can expose kubelet endpoints capable of executing commands in containers on the node.
- The analyzer does not infer a reachable kubelet endpoint, a particular running container, successful authentication/authorization at the kubelet, or command execution. It records missing evidence for kubelet configuration, endpoint reachability, fine-grained authorization behavior, and observed operation.
- RoleBinding-scoped grants do not produce cluster-scoped Node proxy candidates; ClusterRoleBinding is required for the cluster-scoped Node request modeled here.
- Regression tests cover exact Node resourceNames, the `get` permission risk boundary, and exclusion of namespaced RoleBinding grants.
- Semantics references: [Kubernetes kubelet authentication/authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/) and [RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/).


### Constrained impersonation action resource-name semantics — 2026-12-06

- Action grants now preserve resourceNames only for request verbs where Kubernetes can apply a name constraint. Collection `create` and `deletecollection` candidates remain unbound to a specific object name; named operations retain exact names.
- Name-restricted `list`/`watch` action candidates explicitly record the requirement for a matching `metadata.name` field selector.
- Regression tests cover create-versus-update behavior and name-restricted list/watch action grants. The identity and action grants remain independent; Kubernetes' constrained impersonation model does not pair a specific action grant with one particular impersonated identity.


### Constrained ServiceAccount identity namespace semantics (2026-12-06)

For `authentication.k8s.io` `impersonate:serviceaccount`, evaluate the identity permission against the RoleBinding's namespace (or cluster scope for ClusterRoleBinding), while keeping the impersonated ServiceAccount namespace unresolved unless independently evidenced. The RoleBinding namespace is the scope of the grant, not proof of the target ServiceAccount's namespace. The analyzer therefore preserves an explicit `resourceNames` target name without assigning the binding namespace to the target identity. This distinction follows the Kubernetes constrained-impersonation example where the identity Role/RoleBinding is in `default` and the target ServiceAccount may be in `production`. Candidate status remains `potential`.

### Kubernetes ServiceAccount impersonation namespace semantics — 2026-12-06

Legacy core-API `impersonate serviceaccounts` candidates retain the RoleBinding namespace as the target namespace because the legacy permission is namespace-scoped. Constrained `authentication.k8s.io` `impersonate:serviceaccount` candidates use the RoleBinding namespace only to evaluate the identity permission; that namespace is not copied to the target ServiceAccount, which remains unknown unless independent evidence identifies it. Both paths preserve exact `resourceNames`. This distinction is covered by regression tests for known and inventory-absent legacy targets and constrained cross-namespace targets.

### Constrained impersonation action-scope evaluation — 2026-12-06

Constrained identity/action candidate construction now re-evaluates each action rule through the same resource authorization predicate used by the RBAC analyzer, including the action grant's own RoleBinding namespace or ClusterRoleBinding scope and resourceNames semantics. Action grants remain independently scoped: a single authenticated subject may have separate constrained action candidates in multiple namespaces. Name-restricted list/watch candidates retain the required `metadata.name` field-selector condition; create and deletecollection retain their non-addressable resourceNames behavior. All results remain static potential candidates, not proof of API-server authorization or successful requests.

### Constrained associated-node impersonation subject validation — 2026-12-06

The `impersonate:associated-node` identity mode is now modeled only for ServiceAccount subjects. User and Group subjects cannot produce associated-node identity or constrained-action candidates. ServiceAccount candidates remain `potential` and explicitly require runtime evidence that the authenticated ServiceAccount carries the `authentication.kubernetes.io/node-name` extra matching the target Node; inventory RBAC bindings alone do not prove that association.


### Kubernetes workload Pod-template mutation analysis — 2026-12-06

- Added static candidates for `create`, `update`, and `patch` permissions on Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, and CronJob resources in their respective `apps` or `batch` API groups.
- Collection-create candidates intentionally have no target object name: Kubernetes RBAC resourceNames cannot constrain collection creation. Update/patch candidates retain exact resourceNames and the RoleBinding namespace; ClusterRoleBinding remains cluster-scoped.
- Candidate paths describe potential control over Pod templates and future workload Pods. They do not prove admission acceptance, controller reconciliation, a selected ServiceAccount, runtime identity, or access to existing Pods.
- Runtime verification, workload template diffing, admission evidence, and Planner integration remain unimplemented.
- Regression tests cover create-vs-named-mutation behavior, API-group separation, and RoleBinding namespace scope.



### Kubernetes workload ServiceAccount and controller-Pod evidence correlation — 2026-12-06

- Workload template normalization now retains only the explicit Pod-template `serviceAccountName` and `automountServiceAccountToken` setting, including the nested CronJob jobTemplate path. It does not copy arbitrary Pod-template fields or environment values.
- Workload mutation candidates now expose the configured ServiceAccount name separately from runtime observations. Existing Pods are correlated to a workload only through explicit UID-based ownerReferences, including multi-hop chains such as Pod → ReplicaSet → Deployment.
- Candidate evidence separately records related Pod UIDs and explicitly observed Pod ServiceAccount references. A desired template ServiceAccount is not substituted for the current Pod identity, and owner-reference correlation does not prove an attempted mutation, reconciliation, admission acceptance, or resulting access.
- ClusterRoleBinding workload mutations now correlate known namespaced workload objects across namespaces; namespaced RoleBinding candidates remain constrained to their binding namespace.
- Tests cover transitive owner-reference correlation, differing desired/current ServiceAccounts, CronJob template extraction, and environment-value minimization.

- Workload mutation candidates additionally retain an explicitly configured template `automountServiceAccountToken` boolean and report the current token-mount state for owner-correlated Pods using the same Pod-over-ServiceAccount precedence as Pod-exec analysis. This is configuration evidence only: it does not prove a token file exists, is readable, or has been used.


### Kubernetes workload template snapshot comparison — 2026-12-06

- Added a pure, deterministic `diff_kubernetes_workload_templates(previous, current)` function. It requires matching explicit cluster IDs, correlates workload objects by stable UID, and reports added, removed, or modified workloads with previous/current resourceVersions and SHA-256 fingerprints of a bounded normalized Pod-template projection.
- The projection covers configured ServiceAccount, token automount, Pod-level security context, hostNetwork/hostPID/hostIPC, sanitized Pod-template labels, and normalized container/init/ephemeral-container configuration including image and container security context.
- ResourceVersion-only changes do not create a template diff. Sensitive label keys remain redacted; arbitrary annotations, environment values, Secret contents, and raw API objects are not copied into the diff.
- This is snapshot-difference evidence only. It does not identify the actor or mutation request, prove admission acceptance, establish controller reconciliation, or correlate a changed template to a newly created Pod. No automatic Attack Graph edge or confirmed escalation is emitted.

- The snapshot diff is now exposed as `aptt assets diff-kubernetes-templates --cluster-id <id> <before.json> <after.json>`; it emits structured JSON with explicit interpretation limits. It is an offline analysis command and does not mutate engagement assets, create findings, or write Attack Graph edges.

## 2026-12-06 Kubernetes workload snapshot/runtime correlation

- Added an offline correlation pass for changed workload templates and Pod observations across two snapshots. Pod-to-workload attribution follows only explicit controller ownerReferences resolved by immutable UID and validated kind, with a bounded 16-hop chain; names and labels are not used to infer ownership.
- Requires operator/collector-supplied timezone-aware snapshot capture times. Kubernetes object `resourceVersion` remains opaque and is never treated as a timestamp.
- Capture timestamps must represent when each Kubernetes inventory was actually collected; file modification time and later import time are not valid substitutes. If collection time is unknown, temporal classification must not be requested.
- Separates Pods retained across both snapshots, newly observed Pod UIDs, and Pods no longer observed. Pod `creationTimestamp` is classified relative to the observation window; a Pod created inside the window is temporally compatible with the template change but event ordering remains ambiguous.
- Reports observed Pod ServiceAccount references and a bounded comparison against the selected workload template identity. Missing identity/timestamp evidence remains unknown rather than being inferred.
- Does not infer that a template mutation caused a Pod creation, that admission accepted a change, that a controller reconciled it, or that a Pod credential was available/used. No findings or Attack Graph edges are created. Audit-event and admission/controller evidence correlation remains future work.
- CLI: `aptt assets diff-kubernetes-templates --cluster-id ... --previous-captured-at ... --current-captured-at ... before.json after.json`. Both capture timestamps must be supplied together and include a timezone.
- Regression coverage includes owner-chain correlation, old-versus-new Pod UID handling, retained Pods after template changes, in-window versus pre-window creation timestamps, ServiceAccount comparison, and timezone validation.

## 2026-12-06 Kubernetes Audit Event correlation

- Added bounded parser for Kubernetes `audit.k8s.io/v1` and `v1beta1` Event/EventList JSON. It retains audit ID, stage, timestamp, verb, username, object reference (API group/version/resource/subresource, namespace, name, optional UID), and numeric response code.
- Request/response bodies, request URI, source IPs, user extra data, annotations, and arbitrary audit metadata are excluded from normalized records. Input is capped at 8 MB and 20,000 events.
- Snapshot-diff CLI accepts optional `--audit-events audit.json`; this requires both explicit snapshot capture timestamps. Correlation is limited to known workload resources (Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs), matching API group/resource, namespace/name, compatible operation, and optional UID.
- Each candidate separately reports identity match (`uid`, `namespace_name_only`, or `uid_mismatch`), whether event time falls within the capture window, audit stage, and response outcome. A 2xx response at `ResponseComplete` indicates a successful API response only.
- Audit event presence does not prove that the event caused the normalized template delta: request/response bodies are deliberately not retained, and admission/controller reconciliation are not represented. No finding or Attack Graph edge is created. Exact patch-field attribution, admission webhook decisions, controller events, and runtime access evidence remain TODO.


## Kubernetes mutating admission webhook audit evidence

The Kubernetes audit importer now extracts only allowlisted `mutation.webhook.admission.k8s.io/round_<n>_index_<n>` annotations. It retains the invocation round/order, webhook configuration name, webhook name, and the boolean indicating whether that invocation mutated the request object. Annotation values are size-bounded and validated; extracted observations are sorted deterministically.

`patch.webhook.admission.k8s.io/...` annotations are deliberately discarded because their payloads contain patch documents and may carry sensitive object values. All arbitrary annotations are discarded as well. A `mutated: true` observation means that the named webhook invocation changed the admission request object; it does not prove that the API request was ultimately admitted, that the resulting object matches a later snapshot, or that a controller reconciled it. A matching audit event remains corroborating evidence only. No finding or Attack Graph edge is created.


## Kubernetes audit-to-runtime temporal correlation

The workload runtime correlator now optionally accepts normalized Audit Event correlations. It groups them by immutable workload UID and keeps the full count of name/UID candidates separately from the stronger subset: exact object UID, in-window timestamp, `ResponseComplete`, and HTTP 2xx. Only that stronger subset contributes audit IDs and mutating-webhook invocation metadata to the runtime correlation. Webhook observations preserve audit ID, round/order, configuration, webhook, and the `mutated` flag.

For each newly observed owner-chain Pod, the correlator compares its creation timestamp with successful exact-UID audit responses. It reports whether at least one such response preceded Pod creation, whether the Pod predates all such responses, or whether evidence is incomplete. This is temporal compatibility only: an audit response does not prove a specific template patch, webhook effect on a particular field, controller reconciliation, or that the Pod was caused by the API request. Name-only, UID-mismatch, denied, non-ResponseComplete, and out-of-window events cannot support the stronger sequence. No findings or Attack Graph edges are created.


## 2026-12-06 Kubernetes controller audit-chain correlation

- Added an offline join from a changed workload to newly observed Pods through explicit controller ownerReferences resolved by exact UID and matching kind/namespace. Bounded owner traversal covers Deployment → ReplicaSet → Pod, CronJob → Job → Pod, Job → Pod, and direct StatefulSet/DaemonSet → Pod ownership.
- Requires a changed workload with an exact-UID, in-window, ResponseComplete 2xx audit correlation. Intermediate ReplicaSet/Job and Pod creation events must independently match exact object UID, API group/resource, namespace/name, create verb, successful response, and the explicit capture window.
- Reports the ordered object chain, matched audit IDs, actor usernames as descriptive metadata, and missing audit objects. Missing or denied/name-only/UID-mismatch/out-of-window events remain evidence gaps.
- Audit usernames are never treated as proof of controller identity. The sequence is temporal and structural corroboration only; it does not prove controller causation, admission outcome for a particular field, workload reconciliation semantics, or runtime access. controller_identity_verified and causal_link_established remain false. No findings or Attack Graph edges are created.
- CLI output is included in aptt assets diff-kubernetes-templates --audit-events ... as controller_audit_chains; both snapshot capture timestamps remain mandatory.
- Regression tests cover Deployment → ReplicaSet → Pod, CronJob → Job → Pod, standalone Job → Pod, direct StatefulSet → Pod and DaemonSet → Pod, multiple Pods per controller, ambiguous/missing controller ownerReferences, missing intermediate events, denied/UID-mismatched creation, wrong resource/namespace, out-of-window events, non-controller usernames, and retained Pod UIDs.


The expanded regression set also verifies that a child event with the right UID but the wrong API resource or namespace is not accepted, and that an ordinary human username remains metadata rather than controller identity evidence. Direct StatefulSet and DaemonSet ownership are tested without inventing an intermediate ReplicaSet; standalone Job → Pod also has dedicated coverage.

### Kubernetes controller audit-chain regression coverage — 2026-12-06

- Added dedicated direct DaemonSet → Pod coverage with exact-UID successful in-window audit events.
- Added one-to-many coverage: every newly observed Pod under the same controller receives an independent chain result and its own Pod creation event; the shared parent mutation event is retained in each chain.
- Added negative cases for multiple controller: true ownerReferences, non-controller ownerReferences, missing owner UID targets, and namespace mismatch. Ambiguous or unresolved ownership produces no controller attribution.
- The analyzer still does not infer a controller identity from audit usernames or promote temporal/structural matches to causal links, findings, or Attack Graph edges.

## Unified Kubernetes assessment result — 2026-12-06

- Added a deterministic read-only aggregation layer combining previous/current inventory summaries, current-snapshot RBAC grants and privilege-path candidates, workload-template changes, normalized Audit Event correlations, workload-to-Pod temporal evidence, and exact-UID controller audit chains.
- The aggregate preserves source SHA-256 values, explicit capture times, object counts by kind, audit provenance, and per-layer interpretation boundaries.
- Exposed the same result through CLI command: `aptt assets analyze-kubernetes --cluster-id ... --previous-captured-at ... --current-captured-at ... --audit-events audit.json before.json after.json`.
- Exposed a read-only engagement-scoped API endpoint: `POST /v1/engagements/{engagement_id}/kubernetes-analysis`. It accepts both snapshot JSON documents, Audit Event JSON, explicit cluster identity, and timezone-aware capture times. It does not import or mutate engagement assets.
- Static RBAC paths and temporal/audit correlations are returned as analysis evidence only. The aggregate explicitly reports `findings_created=false` and `attack_graph_edges_created=false`; only previously imported explicit inventory relationships remain persisted.
- This is not yet Core Planner integration, persisted hypothesis lifecycle, or confirmation of authorization, causation, controller identity, runtime access, or privilege escalation.



## Kubernetes RBAC snapshot delta — 2026-12-06

- The unified analysis now evaluates RBAC grants and derived privilege-path candidates independently against both inventory snapshots.
- Stable identities distinguish a record's binding, subject, role/rule and (for paths) actor, target and action-grant provenance. Permission/rule changes under the same identity are reported as `modified`; new and disappeared records as `added` / `removed`; unchanged records remain visible.
- Each delta reports previous/current counts and per-status counts, with normalized previous/current records. Duplicate identities and cross-cluster comparisons are rejected rather than silently merged.
- These are configuration deltas, not proof of effective authorization, credential availability, exploitation or privilege escalation. No findings or Attack Graph edges are created.


## Kubernetes workload ServiceAccount ↔ RBAC delta correlation — 2026-12-06

- The unified assessment now joins desired workload-template ServiceAccount references, observed Pod ServiceAccount identities, and added/removed/modified RBAC grant records.
- Workload-to-Pod association requires explicit ownerReference UID chains, bounded to 16 hops and same-namespace ownership. Names or labels alone are not used to associate Pods with workloads.
- Missing serviceAccountName is normalized to Kubernetes' default ServiceAccount identity for both workload templates and Pods.
- RBAC grant matching uses ServiceAccount subject name plus explicit subject namespace, or RoleBinding namespace where Kubernetes binding scope supplies it. A ClusterRoleBinding subject with no namespace remains unresolved and is not guessed.
- The result distinguishes desired template identity from runtime Pod identity and reports matching RBAC delta records separately. It does not infer that a workload used a permission, possessed a token, authenticated as that ServiceAccount, or caused an RBAC change.
- The correlation is exposed as workload_service_account_analysis in the unified CLI/API result. It remains read-only analysis evidence: no findings or Attack Graph edges are created.
- Regression coverage verifies a workload ServiceAccount transition, exact Pod owner UID linkage, runtime identity snapshots, and corresponding RBAC grant removal/addition.


## Persistent Kubernetes assessment history — 2026-12-06

- Added PostgreSQL migration `0019_kubernetes_assessment_history` and append-only `kubernetes_assessment_analyses` records scoped to an Engagement and cluster.
- Each record stores the normalized unified analysis, analyzer version, capture window, actor, exact UTF-8 byte lengths and SHA-256 digests of the previous inventory, current inventory and Audit Event source documents.
- Raw source documents are not duplicated in this history table. Kubernetes inventory imports retain their own normalized content-addressed artifacts; analysis provenance hashes permit integrity/reference checks without retaining raw Audit Event request metadata.
- `POST /v1/engagements/{engagement_id}/kubernetes-analysis` now persists the result and returns its immutable `analysis_id` and provenance.
- `GET /v1/engagements/{engagement_id}/kubernetes-analyses` lists bounded metadata; `GET /v1/engagements/{engagement_id}/kubernetes-analyses/{analysis_id}` retrieves the full result. Reads are engagement-scoped; no update/delete operation is exposed.
- Storage rejects non-active engagements, mismatched cluster identities, malformed hashes, invalid capture windows, unsupported result types and any result claiming findings/Attack Graph edges were created.
- Startup schema verification includes the Kubernetes inventory-import and assessment-history tables.
- Migration downgrade removes only the history table and its indexes; no findings or graph relationships are touched.

- Each stored normalized result also receives its own canonical JSON SHA-256 digest; full retrieval recomputes and verifies this digest before returning the result. A corrupted stored analysis fails closed.


## Deterministic Kubernetes evidence-gap planning

- Added a deterministic planner that consumes the unified Kubernetes assessment result and emits bounded, stable evidence-gap records for potential RBAC privilege paths.
- Groups equivalent actor/target/path candidates while retaining the originating binding UIDs, role UIDs, rule indices, conditions, and deduplicated missing-evidence requirements.
- Separately emits controller/runtime correlation gaps from missing exact-UID audit objects; temporal gaps are not merged into static RBAC capability claims.
- The planner emits operator-facing evidence requests only. It does not generate executable commands, create tasks, execute actions, alter findings, or create Attack Graph edges.
- Recommendations explicitly retain the normal Scope, impact, operating-mode, approval, audit, and task lifecycle requirements for any later operator-created task.
- The unified analyze_kubernetes_assessment() result now includes planner_analysis; API and CLI consumers receive the same deterministic plan and persisted assessment history includes it in the canonical result digest.
- Regression tests cover grouping, determinism, invalid confirmation state, exclusion of non-potential paths, temporal evidence gaps, and end-to-end embedding into unified Kubernetes assessment output.
- Remaining: connect evidence-gap records to the engagement-wide Core Planner/coverage model and task creation workflow. This initial Kubernetes planner is deliberately a read-only evidence-planning adapter, not yet the full cross-domain Core Planner.


## Shared engagement evidence gaps and Kubernetes coverage projection

- Added canonical Core models for evidence gaps and coverage dimensions. Evidence gaps carry stable identity, domain, source type/reference, subject references, unresolved status, required evidence, conditions, and provenance.
- Kubernetes Planner validates its emitted gaps against the shared model and emits bounded RBAC and controller/runtime coverage summaries. Network scan analysis maps deterministic follow-up recommendations to stable EvidenceGapRecord entries, preserving parser, source SHA-256, recommendation ID, target, required evidence, and non-confirmation status.
- Network ResearchReport responses and saved reports carry shared evidence_gaps and coverage fields. The initial network producer covers only gaps represented by current deterministic follow-up recommendations; it is not a claim of exhaustive port, host, or protocol testing.
- Recommendations across Kubernetes and network reports use the shared FollowUpRecommendation contract and carry explicit evidence-gap, source-domain, and source-reference links.
- Engagement API projections:
  - GET /v1/engagements/{engagement_id}/evidence-gaps
  - GET /v1/engagements/{engagement_id}/coverage
- Evidence-gap projection combines the newest integrity-verified Kubernetes analysis per cluster with bounded saved scan-report snapshots. Report gaps retain report ID, parser, and source hash. Historical scan-report gaps are not automatically superseded or resolved by later reports.
- Coverage aggregates evidence counts and unresolved gaps by domain and source type. Counts are additive across source snapshots, not percentages or deduplicated asset counts; they do not imply exhaustive testing or effective authorization.
- Retrieval is read-only and never changes gap status. A separate POST /v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/tasks endpoint now supports an explicit operator-selected task handoff.
- The handoff requires the operator to provide the concrete target, action, tool ID, actor, and idempotency key. It links immutable gap/analysis provenance into task input, reserves that provenance field against caller spoofing, and delegates creation to the existing create_task path.
- Scope mode, allowlist evaluation, execution-impact ceiling, operating mode, approval requirements, idempotency, and task audit events are therefore evaluated by the same lifecycle as ordinary tasks. The bridge does not dispatch a command, create an executable recommendation, or silently resolve the source gap.
- Regression tests cover missing/stale gaps, reserved provenance, task provenance, and the normal task policy decision.
- Remaining: generalize evidence-gap producers across non-Kubernetes domains and ingest independent evidence to resolve gaps only when explicit requirements are satisfied.


## 2026-12-06 Persistent engagement Evidence Gap lifecycle

- Added PostgreSQL-backed `engagement_evidence_gaps` registry keyed by engagement and stable gap ID, plus append-only `evidence_gap_events`.
- Network scan-report and newest-per-cluster Kubernetes analysis snapshots are ingested into the registry when the engagement evidence-gap API is read or a gap task/status action is requested.
- Repeated reads of the same source record (same record type, ID and SHA-256) do not increment occurrence counts or append duplicate observation events.
- New source records update latest provenance, last-seen time and occurrence count while preserving analyst lifecycle state.
- A later observation reopens a gap previously marked `resolved` or `inconclusive`; this is recorded as a distinct `reopened` event. It does not confirm a vulnerability.
- Analyst status transitions are append-only and currently support `unresolved`, `in_progress`, and `inconclusive`. The API intentionally rejects `resolved` until independent evidence attachments and review are implemented.
- Task creation now resolves its source lineage from the persistent registry and continues to use the ordinary task lifecycle and policy checks.
- Added status and event-history API routes. Gap confirmation remains `not_confirmed`; no findings or Attack Graph edges are created.
- Remaining work: content-addressed evidence attachment storage, independent evidence provenance, review requirements for resolution, and a complete transition policy for reopened/resolved gaps.


## Evidence Gap artifact attachments

- Evidence Gap records now accept append-only references to existing immutable Task artifacts through the engagement-scoped evidence endpoint.
- Attachment verifies the artifact belongs to a task in the same engagement and recomputes SHA-256 over stored bytes before recording the reference.
- Each attachment is an `evidence_attached` event carrying task/artifact identity, source digest, actor, and review note. It does not mutate gap status, satisfy required-evidence semantics automatically, confirm a vulnerability, or create Attack Graph edges.
- Evidence sufficiency review and a controlled `resolved` transition remain intentionally unimplemented; a human or future review policy must evaluate whether attached material actually satisfies each required evidence item.


## Kubernetes → shared Evidence Gap normalization — 2026-12-06

- Fixed the ingestion boundary between the Kubernetes deterministic planner and the engagement-wide Evidence Gap registry.
- Kubernetes planner records express evidence requirements as `missing_evidence`; the canonical registry contract uses `required_evidence`. Ingestion now normalizes both forms instead of silently persisting an empty requirement list.
- Preserved Kubernetes-specific provenance fields (cluster, path kind, actor, target, namespace and exact binding/role/rule references) inside the canonical provenance object.
- Rejects malformed non-object provenance and non-list evidence requirements rather than serializing invalid shapes.
- Added an API regression fixture that verifies canonical registry retrieval retains the requirements and provenance before the normal operator-selected Task bridge is used.
- This is a prerequisite for the still-open engagement-wide Core Planner integration; it does not yet implement cross-domain recommendation arbitration, arbitrary entry-point planning, scope enforcement, or task automation.


## Initial engagement-wide Core follow-up projection — 2026-12-06

- Added `GET /v1/engagements/{engagement_id}/follow-up-plan` as a read-only Core-facing projection over the persistent engagement Evidence Gap registry.
- Correlates canonical gaps with the latest persisted Kubernetes planner recommendations per cluster and saved network-report recommendations using stable `evidence_gap_id` values.
- Retains gaps with no source recommendation as explicit manual evidence requests instead of dropping them.
- Includes assessment profile, operating mode, execution-impact profile and scope mode as context; this first slice does not yet evaluate per-operation prerequisites or filter actions by those settings.
- Exposes required evidence, source-record provenance, status, priority, recommendation and the normal task handoff requirements.
- Task creation remains operator-selected and goes through the existing task API, which performs the normal Scope/impact/mode/approval/audit checks. The plan never creates or dispatches tasks.
- Added API tests for Kubernetes source correlation, canonical missing-evidence normalization, engagement context, and non-automatic task/execution guarantees, plus unknown-engagement handling.
- This is not completion of Milestone 7 Core Planner: arbitrary entry-point selection, selected-operation prerequisite evaluation, backward/forward/parallel branching, profile-aware recommendation eligibility, and CLI/GUI parity remain open.


## 2026-12-06 — Core operation registry and arbitrary-entry planner

Implemented a first data-driven operation registry for network service inventory, web/API endpoint inventory, source/SBOM review, Kubernetes inventory/audit import, Kubernetes RBAC-path review, and workload-change review. Each operation declares accepted entry points, input/evidence prerequisites, expected evidence outputs, action category, and source operations that can satisfy missing evidence.

The API now exposes registry discovery and an engagement-scoped selected-operation plan. A selected operation can be evaluated directly without completing unrelated prior phases. Missing evidence creates deterministic backward branches; independent prerequisites can be collected in parallel; a completed prerequisite operation exposes forward candidates with their remaining evidence requirements. The plan is advisory only and does not create tasks, execute tools, or bypass the ordinary task policy gates.

Tests cover the pure Core planner and API entry points, including profile/impact rejection and branching. Remaining work includes persisted operation/run state, linking task results and attached artifacts back into replanning, broader operation coverage, richer assessment-profile constraints, and GUI/CLI parity. Milestone 7 remains in progress.


The operation registry is now also exposed through the headless CLI (aptt operations list and aptt operations plan). CLI and API both call the same pure Core builder; CLI tests verify a direct Kubernetes entry point and confirm that planning does not automatically execute work. GUI selection remains outstanding.


## Canonical Kubernetes evidence resolution for Core Planner — 2026-12-06

- Added a shared resolver for engagement-scoped immutable Kubernetes assessment-analysis references.
- The resolver does not accept a caller-selected evidence key. It derives inventory, RBAC-binding, audit-event and workload-snapshot keys from the stored analysis structure, after the storage loader has enforced engagement ownership and verified the stored analysis digest.
- The returned provenance distinguishes integrity of the persisted analysis result from raw source digest handling: source document digests were recorded at ingestion and are not recomputed because raw documents are not retained in the history table.
- API, CLI and GUI now expose the same source-reference flow. Legacy evidence labels remain unverified and cannot satisfy prerequisites.
- Still open: trusted resolution for task artifacts (including semantic review), saved scan reports, SBOMs and additional domains; persistent operation plans; Task → Result → Evidence → Replanning.


## Persistent Core operation plan history — 2026-12-06

- Added Alembic migration `0022_core_operation_plans`; plan requests and outputs are persisted as immutable engagement-scoped JSONB snapshots with SHA-256 verification on retrieval.
- API now returns `plan_id`, digest and creation metadata, and exposes bounded history/detail endpoints.
- CLI plan evaluation persists snapshots and `aptt operations history` reads them.
- No task is created and no tool is executed by plan persistence. Next integration must explicitly hand a selected branch to the existing Task Manager, preserving its queue-time Scope/impact and approval checks.


## Explicit Core plan → Task Manager handoff — 2026-12-06

- Added `POST /v1/engagements/{engagement_id}/operation-plans/{plan_id}/tasks` for explicit operator-selected handoff.
- Handoff requires an active engagement, an integrity-verified stored plan, `ready_for_analysis` status, and a registered operation/entry-point pair.
- The requested action category is not accepted from the client. It is derived from the current Core operation registry and passed to the existing `create_task` lifecycle.
- Concrete target, tool ID, actor and idempotency key are explicit operator inputs. The task stores plan ID/digest and operation lineage alongside the original planner inputs.
- Existing queue-time Scope and execution-impact checks, operating-mode behavior, approval gates and Task audit events remain in force. No automatic start or dispatch is performed.
- Regression tests cover ready-plan handoff, lineage, idempotent retry and rejection of an unready plan.
- Remaining: ingest Task Result and immutable artifacts as provenance-backed canonical evidence, replan from actual result state, expose equivalent CLI/GUI workflows, and broaden trusted evidence resolution.


## Core plan Task Result and artifact lineage — 2026-12-06

- Added `GET /v1/engagements/{engagement_id}/operation-plans/{plan_id}/task-results`.
- Storage matches Tasks by exact persisted Core lineage (plan ID, plan digest, operation ID and entry point) within the engagement. It does not accept caller-supplied task IDs.
- Returned Task result JSON is explicitly labeled `task_lifecycle_persisted_not_independently_signed`.
- Artifact bytes are re-hashed and size-checked against immutable storage metadata; integrity failures fail closed.
- The response labels artifacts `semantic_review_status=not_reviewed` and `evidence_eligible=false`. This intentionally prevents mere artifact upload or a worker result from satisfying Core prerequisites.
- Tests exercise plan-to-task lineage, completed result retrieval, artifact integrity metadata and the semantic-review gate.
- Remaining: append-only semantic review, evidence-category mapping, actual evidence promotion/replanning, CLI/GUI parity, and trusted evidence resolution for other domains.


## Operator review of Core Task artifacts and evidence-backed replanning — 2026-12-06

- Migration `0023_core_task_artifact_reviews` adds append-only semantic review events.
- Review writes validate active persisted plan identity, exact Task lineage, Task success, artifact ownership, byte integrity and operation-declared evidence category.
- Review history is never overwritten. The latest review per artifact controls current eligibility; rejection revokes the grant while retaining prior decisions.
- `resolve_core_task_artifact_evidence` rechecks artifact digest, byte length and Task status before producing evidence records.
- API and CLI Core planning merge these reviewed records with the existing Kubernetes assessment resolver.
- Kubernetes evidence sources include the originating cluster ID; the Core operation planner requires a matching cluster context before satisfying Kubernetes prerequisites.
- Tests exercise accepted evidence enabling a dependent operation and a subsequent rejection removing that prerequisite.
- CLI provides `operations review-artifact` and `operations reviews`; plan evaluation in CLI and API consumes the same accepted evidence resolver.
- The CLI already exposes `operations review-artifact` and `operations reviews`, and the transitional PySide6 client has a narrow artifact-review panel. These are implemented slices, not full CLI/GUI parity or completion of the GUI product. Remaining Core work includes operation-specific target/context binding beyond Kubernetes cluster identity, trusted evidence resolvers for network/web/source/SBOM/report domains, and stronger end-to-end planner/task/result/review/replanning coverage.


## GUI evidence-review workflow — 2026-12-06

- Core Planner now exposes plan-scoped Task Results and artifact review history in the desktop GUI.
- Review submission includes decision, artifact ID, reviewer, rationale and an operation-declared evidence category.
- Acceptance requires a category; rejection sends no category. The server remains authoritative for exact plan lineage, succeeded Task status, artifact integrity and append-only review persistence.
- After submission, the GUI refreshes result and review views. Accepted review evidence is consumed on subsequent planner evaluations by the existing trusted evidence resolver.
- This closes the missing GUI review interaction for the Kubernetes-backed evidence path; CLI review/history remains available.


## Database-enforced immutability for Core artifact reviews — 2026-12-06

- Migration `0024_core_task_artifact_review_immutability` adds a trigger preventing UPDATE/DELETE of `core_task_artifact_reviews`.
- Tests verify the database rejects both mutation paths; append-only semantics no longer rely solely on application code.


## Replanning lineage revalidation — 2026-12-06

- `resolve_core_task_artifact_evidence` now reloads each accepted artifact's persisted Core plan through the digest-verifying plan reader.
- Evidence promotion requires exact equality between the Task's stored Core lineage and the plan's immutable ID/digest/operation/entry point.
- Broken plan references or altered Task lineage raise a provenance error rather than silently promoting evidence.


## 2026-12-06 — Roadmap sequencing correction: defer GUI expansion

- Reconciled the implementation audit with the current repository: CLI artifact-review submission/history commands are present, and a narrow transitional PySide6 artifact-review workflow is present. Older audit wording that called these wholly missing was stale.
- Clarified that these partial client integrations do not establish full CLI/GUI parity and do not close Milestone 7.
- Reaffirmed the delivery order: finish Milestone 7, complete remaining required Milestones 0–6, complete standalone/autonomous desktop delivery, and implement optional local LLM integration last.
- Broad GUI feature work and Tauri migration are explicitly deferred until Core exit gates, headless CLI parity, PostgreSQL/recovery/security gates, and documentation accuracy are satisfied. Existing PySide6 is retained as a transitional fallback and receives only critical fixes/maintenance meanwhile.
- The Tauri 2 + React + TypeScript target architecture remains selected; no Core logic is to be ported into the frontend.


## Headless CLI Task handoff and result inspection — 2026-12-06

- Added shared `vre.core.task_handoff.handoff_core_operation_plan`, used by both the API endpoint and CLI.
- `aptt operations handoff` requires engagement, plan, target, tool, idempotency key and actor. Optional approval and third-party flags are explicit. It creates a Task but never dispatches it.
- `aptt operations task-results` returns the plan-scoped Task results and artifact integrity metadata.
- CLI regression coverage verifies Task lineage, `awaiting_operator` status, no automatic execution and result retrieval.
- This is headless CLI parity for plan handoff/result inspection, not completion of all Milestone 7 parity requirements.


## 2026-12-06 — Operation-context binding for reviewed Core evidence

- Reviewed Task artifact evidence now carries the authoritative target from the persisted Task row, alongside its exact plan/operation lineage and semantic-review provenance.
- Core planning filters contextual evidence before satisfying prerequisites: Kubernetes evidence is matched to the selected cluster ID; network evidence to the selected target; web/API evidence to the selected base URL; and source evidence to the selected source reference.
- Context comparisons are exact and fail closed when a contextual source is absent or does not match. This prevents a reviewed artifact from one target or source from being reused to satisfy another operation context.
- Added regression coverage for matching and mismatching network targets. The same context-binding path is shared by web/API and source evidence categories.
- This is a context-integrity improvement, not a trusted resolver for imported network reports, web/API artifacts, source repositories, SBOMs, or report snapshots. Those resolvers and their immutable provenance checks remain open.


## Task target and planned-context consistency — 2026-12-06

- The shared Task handoff service now enforces exact target consistency for network, web/API and source operations.
- It compares the Task target against the immutable plan request's `target`, `base_url` or `source_ref`, respectively; mismatch returns a policy conflict and creates no Task.
- Kubernetes remains bound by the separately supplied cluster ID, which is already checked during evidence resolution.

## 2026-12-06 — Fail-closed contextual evidence promotion

- Tightened the shared Core operation planner: Network, Web/API, Source and Kubernetes evidence can no longer be promoted when the selected operation omits its required context identifier.
- Previously, an absent operation context acted as a wildcard and allowed any source record with a context field to remain in the verified-evidence set. It now fails closed; the caller must explicitly provide the matching target, base URL, source reference or cluster ID.
- Added regression coverage for contextless Network, Web/API and Source operations. Existing positive and negative exact-match cases remain in place.
- This is a prerequisite-integrity fix, not a substitute for dedicated persisted Network/Web/Source/SBOM/report resolvers.


### 2026-12-06 — Full lineage revalidation at Evidence resolution

- The reviewed Task-artifact resolver now joins review, artifact, Task, and immutable Core plan records within the same engagement; the artifact must also belong to the exact Task named by the review.
- Only the latest review for an artifact is authoritative. A later rejection revokes an earlier acceptance.
- Before promotion, the resolver rechecks artifact digest/size and succeeded Task status, recomputes the immutable plan snapshot digest, and compares all four Task lineage fields (plan ID, plan digest, operation ID, entry point) against the persisted plan.
- A missing or mismatched Task lineage is excluded from trusted Evidence rather than being accepted because a prior review exists.
- Added an API/storage regression path that tampers with the Task's plan digest after review, verifies that no Evidence is resolved, and restores the original lineage for the remaining lifecycle assertions.
- This strengthens the Task → Artifact → Review → Evidence trust boundary. It does not yet implement dedicated imported Network/Web/API/Source/SBOM/report resolvers or full cross-domain replanning.


### 2026-12-06 — Immutable planner-input binding for resolved Evidence

- Evidence resolution now loads the original persisted Core plan request and requires the Task's persisted `operator_inputs` to equal the request's `inputs` as decoded JSON objects.
- This prevents a Task from retaining valid plan identifiers while its domain context (for example, Kubernetes cluster ID) is silently changed after handoff.
- For Network, Web/API, and Source operations, the persisted Task target is independently compared with the corresponding planned `target`, `base_url`, or `source_ref` value before Evidence is promoted.
- Added a regression case that tampers with the Task's operator context after an accepted review and verifies that the resolver returns no Evidence; the original context is restored before the separate lineage-tampering assertion.
- Kubernetes Task target is deliberately not equated with `cluster_id`: it is a separate Task Manager target field, while the stable cluster identity is bound through the exact planner-input comparison.

### 2026-12-06 — Network Task artifact target revalidation

- Added an end-to-end regression for the Network service-inventory path: create a ready plan, hand it to Task Manager, complete the Task, store an artifact, and accept its declared `network.services` evidence category.
- The test verifies that the accepted artifact is initially resolved with the planned target, then changes the persisted Task target and confirms that the resolver returns no Evidence. Restoring the original target restores the same resolved Evidence.
- This exercises the independent Task-target binding at the final Evidence promotion boundary, not only the earlier handoff validation. A Task retaining the original planner inputs and plan lineage cannot promote reviewed evidence after its target is changed.
- CI run `47646248384` passed: Ruff, full quality test suite, PostgreSQL migration/downgrade/re-upgrade, fuzz-smoke, Windows installer checks, Compose validation, and both non-root container image builds.

### 2026-12-06 — Engagement-scoped SBOM Evidence resolver

- Added `sbom_report_artifact` as an explicit Core evidence source reference. The resolver accepts only decimal report IDs and loads the SBOM through a report whose `engagement_id` exactly matches the active engagement.
- Added `get_engagement_sbom_document`, which joins the report, SBOM link, and content-addressed artifact under that engagement boundary, then rechecks stored byte length and SHA-256 before returning the artifact.
- The resolver derives `source.components` only from the report's normalized component inventory and supported CycloneDX/SPDX metadata. Provenance includes report ID/reference, engagement ID, artifact digest and size, media type, source name, format, and integrity/ownership verification. The planner must also supply the exact `source_ref` (`report:<id>`); missing or mismatched context cannot satisfy the source-domain prerequisite.
- Fixed report persistence to include parsed `sbom_document` metadata, allowing the existing original-byte artifact persistence path to execute for SBOM reports.
- Added an end-to-end regression covering an engagement-owned CycloneDX report, planner acceptance with exact report context, and rejection when another engagement attempts to reuse that report.
- CI run `47648407866` passed: Ruff, full quality test suite, PostgreSQL migration/downgrade/re-upgrade, fuzz-smoke, Windows installer checks, Compose validation, and both non-root container image builds.

### 2026-12-06 — Engagement-scoped Network report Evidence resolver

- Added migration `0025_report_source_artifacts` to retain original bytes for non-SBOM scan reports as report-owned source artifacts, with SHA-256, byte length, media type and source-name metadata. The report artifact is linked by its exact report ID and cascades only with its owning report.
- The analyze path now carries the original source text into report persistence for supported parsers, including the generic JSON parser. Persistence rejects missing/mismatched source digests and oversized source artifacts; the storage loader rechecks byte length and SHA-256 on every resolution.
- Added the explicit Core source type `network_report_artifact`. Resolution is constrained to a report owned by the requested engagement, supported network scanner formats, a normalized non-empty host/service inventory, and exact target binding. IP targets and CIDRs are checked against every observed host; hostname targets require exact normalized hostname equality.
- Evidence provenance includes report ID/reference, engagement, selected target, artifact digest/size, media type, parser, inventory counts, and independent integrity/ownership/target-binding flags. The existing Core context matcher still requires the selected operation's exact `inputs.target`; missing context cannot promote Network evidence.
- The resolver emits `network.hosts` and/or `network.services` only when the corresponding normalized inventory exists. It does not merge imported reports with Task Manager artifacts; those continue through their separate semantic-review and lineage resolver.
- Added an API regression covering successful report resolution, rejection for a different target, rejection across engagements, same-length raw-byte tampering detection, and successful resolution after restoration.
- This closes the imported Network report source path only. Dedicated Web/API and source-code resolvers, broader Kubernetes evidence aggregation, continuation/replanning and complete CLI/API parity remain open; Milestone 7 is not complete.


### 2026-12-06 — Engagement-scoped Web/API report Evidence resolver

- Added the explicit web_report_artifact source type for supported ZAP XML, Burp XML, and Nuclei JSON/JSONL/text reports. Original source bytes are loaded through the existing report-owned artifact store and revalidated for exact Engagement/report ownership, byte length, and SHA-256 on resolution.
- The resolver derives endpoints only from normalized finding URLs. Every finding must contain an absolute HTTP(S) endpoint, and every endpoint must match the selected inputs.base_url origin by scheme, normalized hostname, and effective port. Mixed-origin reports, relative URLs, malformed URLs, unsupported parsers, and empty finding sets fail closed.
- The planner supplies the selected base_url from its own validated request inputs; callers cannot attach an arbitrary base URL to an evidence-source reference. Provenance records the report ID/reference, Engagement, source digest/size, parser, endpoint counts, and independent integrity/ownership/origin-binding flags.
- The resolver emits web.endpoints and, when API-shaped paths are present, web.api_surface. Query strings are preserved in endpoint URLs; fragments are rejected.
- Added API integration coverage for successful ZAP report resolution, wrong-origin rejection, cross-Engagement rejection, raw-byte tamper detection, and successful resolution after restoration. Added direct resolver tests for mixed-origin and relative-URL rejection.
- The Web/API imported-report path is implemented, but broader scanner-format fixtures, imported-report metadata tampering tests, Source Code Evidence, cross-domain continuation/replanning, and full M7 completion remain open.


## 2026-12-06 — Normalized report metadata integrity binding

- Added Alembic migration `0026_report_metadata_integrity` with SHA-256 columns for normalized report JSON on non-SBOM and SBOM report-artifact links, plus a separate digest for SBOM document metadata.
- After the final report serialization (including its assigned report ID), ingestion hashes the exact PostgreSQL JSONB text representation. Loaders hash the same database representation, avoiding Python-versus-JSONB number and serialization differences.
- Engagement-scoped Network/Web report loading now verifies both original source bytes and normalized report metadata against their independently persisted digests. The Web resolver shares this loader.
- Engagement-scoped SBOM loading verifies original content bytes, normalized report JSON (including component inventory), and the separately stored normalized document metadata.
- Missing legacy metadata digests fail closed: pre-migration artifact rows are not promoted to trusted Evidence until they are re-imported with integrity bindings. This avoids silently trusting an unverifiable historical normalization.
- Regression coverage tampers with normalized Network report JSON, SBOM component metadata, and SBOM document metadata and confirms that the storage resolvers reject the altered records; existing raw-byte tamper checks remain.
- This is integrity binding within the application database, not a signature or protection against an attacker who can rewrite both data and digest columns. Database access controls and backups remain part of the trust boundary.


## 2026-12-06 — Source Code report Evidence resolver

- Added `source.code_review` to the deterministic Core operation registry. It requires an explicit `source_ref` and trusted `source.findings`; it is analysis-only and does not execute target code.
- Added the `source_code_report_artifact` source type for the native `source_code` analyzer and SARIF 2.1.0 imports. Resolution is limited to a report owned by the active Engagement, with exact report reference, original source-byte SHA-256/size, normalized report metadata digest, and parser identity checks.
- Native analyzer findings retain their analyzer identity, finding ID, CWE identifier, and file/line/column provenance. SARIF findings retain tool/rule metadata, CWE tags, and physical source locations; SARIF one-based columns are normalized to zero-based offsets. Empty, malformed, locationless, cross-Engagement, or incorrectly bound reports fail closed.
- The resolver exposes candidate findings and bounded Django/DRF route/security/object-access context as `source.findings`. Provenance explicitly marks the findings as unconfirmed; static-analysis output is not proof of exploitability or authorization failure.
- The non-SBOM report loader is now named `get_engagement_report_source`; the former Network-specific function remains as a compatibility alias. Network, Web/API, and Source Code resolvers share the generic engagement-scoped loader.
- Added API integration coverage for native source-code CWE-78 and SARIF CWE-89 reports, exact source-ref binding, cross-Engagement rejection, and normalized metadata tamper detection.


## 2026-12-06 — Preserve normalized SBOM components in trusted Core evidence

- The engagement-scoped SBOM resolver now returns the validated normalized component records alongside count and provenance metadata. Previously the storage loader exposed the component list, but the Core resolver discarded the records and retained only the count; this made the downstream dependency-review operation unable to consume the actual inventory.
- Each component must be a normalized object. Malformed component collections fail closed instead of being silently filtered or coerced.
- The resolver still binds the inventory to the exact Engagement/report, verifies original artifact bytes and SHA-256, and relies on the normalized report/document metadata digests checked by storage. The raw artifact remains separate from the normalized projection.
- API regression coverage now asserts component name, version, PURL, and artifact digest in trusted `source.components` evidence.
- This is a prerequisite correction for cross-domain evidence correlation, not completion of M7: component-to-runtime attribution, advisory applicability, persistent correlation history, and result-to-replanning remain open.


## 2026-12-06 — Reject empty and malformed SBOM inventories at the Core boundary

- Tightened the SBOM evidence resolver after reviewing the normalized importer contract: CycloneDX and SPDX adapters emit component records with a non-empty package name and an explicit source format.
- An empty component list previously passed the generic list/dict check and could satisfy the `source.components` prerequisite despite containing no dependency inventory. The resolver now rejects empty inventories, nameless records, and records whose declared source format does not match the normalized document format.
- Added focused resolver unit tests for empty inventories, missing/blank names, format mismatch, and preservation of valid package identity data.
- This remains inventory validation only. It does not infer a runtime asset match, vulnerability, or advisory applicability.


## 2026-12-06 — Preserve structured OSV affected-package evidence

- Extended OSV advisory normalization to retain each affected package ecosystem, package name, package PURL when supplied, explicit affected-version list, and bounded range/event records (introduced, fixed, last_affected, and limit).
- Each advisory now also retains the exact PURL used for the lookup alongside the queried version. Existing flattened range/version fields remain for compatibility with current CLI/API consumers.
- Range events are preserved as structured records instead of being available only as display strings. This supports later deterministic version-range evaluation without trying to reverse-parse prose.
- Added regression assertions for ecosystem/package identity, exact queried PURL, version list, and introduced/fixed event preservation; malformed optional affected metadata remains tolerated.
- This is structured advisory evidence from an exact OSV package/version query, not runtime attribution or a final applicability verdict. Vendor backports and distribution package revisions still require separate evidence.


## 2026-12-06 — Conservative OSV component-version applicability

- Added a deterministic tri-state evaluator that binds an advisory affected-package record to the exact SBOM PURL identity (or exact ecosystem/name when the advisory omits an affected-package PURL).
- Evaluates explicit affected-version lists and OSV `introduced`/`fixed`/`last_affected`/`limit` event intervals. `fixed` and `limit` are exclusive; `last_affected` is inclusive; multiple disjoint intervals are retained and evaluated independently.
- The current range comparator deliberately supports only stable numeric release syntax for the limited `SEMVER` and `ECOSYSTEM` combinations encoded in the evaluator. Pre-releases, vendor-specific versions, git ranges, malformed event sequences, unmatched package identities, and missing exact versions remain `unknown` rather than being guessed.
- Component research now annotates each OSV advisory with a component-specific `affected` / `not_affected` / `unknown` assessment and an explanation. This does not change NVD CVE candidates or claim that an SBOM component is installed on a runtime asset.
- Added regression coverage for exact package binding, explicit versions, exclusive fixed/limit boundaries, inclusive last-affected boundaries, disjoint intervals, unsupported version syntax, and missing versions.
- RPM EVR comparison and strict release-scoped applicability are implemented for the supported PURL/ecosystem cases described below. RPM vendor backports, broader source-to-binary mapping, and Attack Graph consumption of runtime attribution remain open work; Alpine APK release/version applicability is implemented. This evaluator is not a substitute for vendor security tracker evidence.



## 2026-12-06 — Tighten OSV PURL identity and version consistency

- Fixed PURL parsing for package types with a short type segment; the prior parser sliced the normalized identity as though it still contained the `pkg:` prefix and raised a runtime unpacking error for ordinary records such as `pkg:npm/example`.
- Package identity comparison now removes only the PURL version while retaining qualifiers and subpath. Different architecture qualifiers or package subpaths therefore cannot collapse into one advisory identity.
- The evaluator now rejects a component when its explicit SBOM version conflicts with the version embedded in its PURL, including direct evaluator calls outside the research pre-filter.
- Added regression coverage for exact qualifier/subpath matches, mismatches, and explicit-version/PURL conflicts. This remains conservative advisory applicability—not proof of runtime installation or exploitability.



## 2026-12-06 — Debian/Ubuntu vendor advisory lookup and dpkg applicability

- Debian-family PURLs with an explicit `distro=debian-*` or `distro=ubuntu-*` qualifier are queried through OSV's ecosystem/name/version form, rather than a PURL request that may discard distribution qualifiers.
- The OSV request uses the exact package name, Debian/Ubuntu ecosystem, and package version; the distro release qualifier is required and retained in the cache key. OSV's query endpoint does not accept a release selector, so this is not by itself proof of release-specific applicability. Unsupported or missing distro qualifiers fail closed.
- Added a deliberately scoped dpkg version comparator for OSV `ECOSYSTEM` ranges on Debian and Ubuntu, including epochs, Debian revisions, and tilde ordering. Unsupported syntax remains `unknown`.
- Alpine APK PURLs support explicit `distro=alpine-X.Y[.Z]` release binding (normalized to OSV `Alpine:vX.Y`) and APK-tools version ordering. RPM PURLs now use RPM EVR ordering and strict ecosystem binding: numeric distro qualifiers are supported for AlmaLinux, Azure Linux, Mageia, openEuler and Rocky Linux; Red Hat requires an explicit CPE product-stream ecosystem whose release agrees with a recognized `rhel-X[.Y]` qualifier when present; SUSE/openSUSE require explicit product ecosystem metadata and are not inferred from a generic distro slug.
- Regression tests cover the OSV request body, release qualification, Debian version ordering, fixed boundaries, malformed versions, and research-level advisory enrichment. Advisory applicability remains separate from runtime asset attribution and vulnerability confirmation.



## 2026-12-06 — Persist explicit SBOM document membership edges

- Every integrity-backed SBOM import in an engagement now creates/reuses an engagement-scoped `sbom_document` asset, even when the BOM does not declare an OCI image digest.
- Each normalized SBOM component is linked from its source document using a high-confidence `contains_component` relationship with exact report reference, source digest, component identity/PURL/version, and declared membership semantics.
- These edges represent only what the imported SBOM explicitly contains. They do not claim that a component is installed on a runtime host or container; runtime attribution still requires the separate exact OCI manifest/container relationship chain.
- Added an API/storage regression test for document and component asset creation when no image digest is declared.


## 2026-12-06 — Deterministic SBOM-to-running-container attribution resolver

- Added a Core resolver that joins only an SBOM-declared immutable manifest digest to Docker image-inspect RepoDigests, the exact image config ID, and Docker container-inspect Image ID for containers whose state is exactly `running`.
- Mutable tags and container Config.Image references are not used as identity evidence. A tag-only SBOM subject, absent RepoDigest, config mismatch, non-running container, or digest mismatch yields no attribution.
- Both Docker inventory payloads are re-hashed and checked against their parser-provided SHA-256 before correlation. Each derived result retains component identity, manifest/config/container IDs, inventory source hashes, and the explicit evidence chain.
- Added regression coverage for the positive exact chain and negative tag-only, non-running, manifest mismatch, config mismatch, and tampered-source cases.
- This commit adds the deterministic resolver only. Engagement persistence as stable, append-only `runs_component` relationships and order-independent recomputation remain open; the resolver does not claim process-level package loading or runtime exploitability.


## 2026-12-06 — Correct runtime attribution lint and SBOM provenance boundary

- Fixed the import ordering and unused import reported by the `quality` job's Ruff step, which had prevented the test suite from running on commit `33a37ba5`.
- Removed the resolver's unverified `sbom_source_sha256` value: `SBOMDocumentMetadata.raw` is normalized document metadata, not an integrity-backed artifact record, and the previous test fixture demonstrated that an arbitrary string could be presented as a source hash.
- The resolver continues to verify the exact original bytes of both Docker inventories. SBOM artifact digest binding is explicitly deferred to the engagement persistence layer, which must load the trusted report/source-artifact record rather than accept a caller-provided metadata field.
- This is a correctness and CI-gate repair; it does not claim that runtime attribution is persisted or that tests passed before CI reruns.


## 2026-12-06 — Ruff import ordering follow-up

- The first provenance-boundary follow-up commit removed an unused import but did not satisfy Ruff's isort ordering in `tests/test_runtime_attribution.py`; CI correctly caught the remaining `I001` issue before running tests.
- Reordered the Docker parser imports to match the configured Ruff/isort ordering. PostgreSQL schema, fuzz-smoke, and Windows-installer jobs passed on the preceding commit; quality remains unverified until the rerun.


## 2026-12-06 — Persisted SBOM-to-Docker runtime component attribution

- Added an engagement-scoped recomputation path that loads SBOM reports, original SBOM artifacts, Docker image inventory imports, and Docker container inventory imports from the existing PostgreSQL artifact/import tables. No parallel runtime graph or duplicate persistence schema was introduced.
- Before deriving relationships, storage verifies the original SBOM artifact SHA-256 and size, the normalized report JSON digest, the normalized SBOM document JSON digest, and the content-addressed normalized Docker inventory artifact bytes/media type/size. Docker inventory source digests are bound to their persisted import rows and checked against the normalized inventory payload.
- Added a storage-only internal resolver entry point for these verified persisted inventory models. The public Core resolver still hashes the original Docker source text directly; callers cannot bypass that public validation by supplying a claimed digest.
- Recalculation is invoked after SBOM report persistence and after either Docker image or container inventory import. This makes the join independent of evidence arrival order.
- Derived links are engagement-scoped `container_instance --runs_component--> software_component` relationships. Their evidence records the SBOM report/source/document/normalized-report hashes, Docker image/container import IDs and source/artifact hashes, component identity, manifest digest, image config digest, container ID, and the explicit evidence chain. A deterministic provenance key prevents duplicate edges when the same SBOM content/component inventory and Docker inventory artifacts are imported again.
- Legacy SBOM rows without the normalized report/document integrity hashes introduced by the later schema migration are excluded from runtime attribution rather than treated as verified evidence. Integrity mismatches in records that claim to have hashes fail closed.
- Added PostgreSQL storage regression coverage for both evidence arrival orders, repeated SBOM and Docker import idempotency, exact provenance retention, tag-only image inventory rejection, stopped-container rejection, and rejection of tampered persisted Docker artifacts. The full CI run on commit `e5c3777e` passed the Ruff gate and all 706 tests (3 warnings; 86% coverage).
- This remains inventory-level runtime attribution. It does not prove that a package is loaded by a process, that the component is reachable, or that any advisory/CVE is exploitable. Attack Graph/Planner consumption, vendor-specific package applicability, remediation/retest lifecycle, and the PoC Engine remain separate roadmap work.


## 2026-12-06 — Runtime attribution CI verification

- Verified commit `e5c3777e70933a11416cd564fc282684d5413449` with GitHub Actions run [47688528248](https://github.com/pohib/us3fult00l/actions/runs/47688528248).
- `quality`: Ruff passed; pytest completed with **706 passed, 3 warnings** in 61.75 seconds; measured coverage was 86%.
- `postgres-schema`, `fuzz-smoke`, `windows-installer`, and `container-build` all passed.
- The GUI build and fuzz campaign jobs were skipped by workflow conditions; they are not represented as passing.


## 2026-12-06 — Alpine APK OSV applicability

- Added APK version parsing/comparison using the upstream APK token grammar and ordering: numeric segments, leading-zero digit comparison, letter suffixes, ordered `_alpha/_beta/_pre/_rc/_cvs/_svn/_git/_hg/_p` suffixes, commit hashes, and `-rN` revisions. Invalid or unsupported versions return unknown rather than falling back to lexical/semantic-version ordering.
- Added strict Alpine release binding from `pkg:apk/alpine` PURLs with explicit `distro=alpine-X.Y`, `alpine-X.Y.Z`, or equivalent numeric release qualifier, normalized to OSV `Alpine:vX.Y`. An explicit `component.ecosystem` release may be used only when it agrees with the PURL qualifier; conflicts and missing release identity remain unknown.
- OSV affected APK PURLs are compared by exact APK package base identity (type/namespace/name), while distro release is checked independently. This allows source-architecture advisory PURLs to match binary-architecture inventory PURLs without discarding the release constraint.
- Added regression tests for APK suffix/revision ordering, pre-release boundaries, fixed-version boundaries, PURL qualifier binding, source-PURL matching, release mismatch, unqualified PURLs, and invalid version strings.
- Upstream references: [apk package version specification](https://github.com/alpinelinux/apk-tools/blob/master/doc/apk-package.5.scd), [apk-tools version comparator](https://github.com/alpinelinux/apk-tools/blob/master/src/version.c), [OSV schema ecosystem definitions](https://github.com/ossf/osv-schema/blob/main/docs/schema.md), and [OSV PURL ecosystem mapping](https://github.com/google/osv.dev/blob/master/osv/purl_helpers.py).
- CI run [47689274816](https://github.com/pohib/us3fult00l/actions/runs/47689274816) on code commit `f2a228b4`: Ruff passed; pytest completed with **718 passed, 3 warnings** and 86% coverage; PostgreSQL schema, fuzz smoke, and Windows Installer passed. Container image build was still running when this audit update was prepared; no result is claimed for it here.


## 2026-12-06 — RPM EVR applicability and distro scoping

- Added an ASCII-constrained `rpmvercmp`-compatible label comparator with numeric/alpha segment ordering, separator handling, leading-zero normalization, tilde pre-release ordering, and caret post-release ordering.
- Added full `[epoch:]version[-release]` EVR comparison. Missing epoch is treated as zero; missing release sorts below a present release, matching RPM's comparison API. Invalid/unsupported EVR strings remain unknown.
- Added RPM PURL-to-OSV ecosystem binding for `almalinux`, `azure-linux`, `mageia`, `openeuler`, and `rocky-linux` namespaces when their distro release qualifier is recognized. Red Hat requires an explicit CPE-scoped ecosystem; a recognized `rhel-X[.Y]` PURL distro qualifier must agree with the CPE release. SUSE/openSUSE require explicit product ecosystem metadata; a generic distro slug is not guessed into a marketing product name.
- RPM PURL identity comparison ignores architecture/epoch/distro qualifier differences only after package type, namespace/name and exact OSV ecosystem scope are established. The epoch qualifier is incorporated into the installed EVR. Explicit OSV version lists are compared with RPM EVR semantics, including implicit zero epoch.
- Regression tests cover rpmvercmp ordering, epoch/version/release boundaries, explicit versions without an epoch, Rocky Linux release matching, Red Hat CPE stream binding, and release mismatch rejection.
- This is not yet a complete vendor backport engine: binary-to-source package mapping, SUSE/openSUSE product metadata ingestion, vendor tracker provenance and cross-vendor fixed-build correlation remain open.
- Upstream references: [RPM version specification](https://rpm.org/docs/6.0.x/man/rpm-version.7), [RPM version API](https://rpm.org/docs/latest/api/group__rpmver.html), [RPM PURL type](https://github.com/package-url/purl-spec/blob/main/docs/types/definitions/rpm-definition.md), [OSV ecosystem definitions](https://github.com/ossf/osv-schema/blob/main/docs/schema.md), and [OSV PURL mapping](https://github.com/google/osv.dev/blob/master/osv/purl_helpers.py).
- CI run [47690308680](https://github.com/pohib/us3fult00l/actions/runs/47690308680) had failed its first Ruff attempt on one overlong line, which was corrected in the current parent commit. The current head's Ruff/pytest result is pending and is not claimed here.


## 2026-12-06 — RPM distro binding regression matrix and verified CI

- Added end-to-end OSV applicability coverage for RPM PURL namespaces `almalinux`, `azure-linux`, `mageia`, `openeuler`, and `rocky-linux`. Each case derives the OSV ecosystem only from the recognized distro qualifier and evaluates an explicit RPM EVR version record.
- Added negative checks for malformed distro qualifiers and disagreement between an explicit component ecosystem and the PURL release qualifier. Both remain `unknown`; no fallback to upstream package versions is used.
- The previous RPM PURL namespace parsing defect was corrected in commit `f464662f5457a10d92e4cc306bf51f89d06b21b2`. CI run [47690723431](https://github.com/pohib/us3fult00l/actions/runs/47690723431) completed successfully, including Ruff, the full pytest suite, PostgreSQL migration checks, fuzz smoke, Windows installer checks, and container builds.
- RPM EVR comparison and release binding are implemented only for the documented supported identity cases. Vendor backport/build provenance, source-RPM to binary-RPM mapping, remaining distribution normalization, and cross-vendor fixed-build correlation remain open.

## 2026-12-06 — Runtime attribution persistence audit

- Confirmed that runtime attribution persistence is already implemented in the storage layer; it must not be reimplemented as a parallel graph or trust path.
- `save_report()` recomputes after SBOM imports, and both Docker container and image inventory import paths recompute after their import transactions. The resolver verifies SBOM raw bytes, normalized report/document hashes, Docker normalized artifact hashes, import engagement ownership, item counts, and source-digest bindings before creating links.
- Derived `runs_component` edges retain SBOM report/source/document hashes, Docker image/container import IDs and source/artifact hashes, exact manifest/config/container identities, and the evidence chain. Idempotency keys preserve original evidence on duplicate imports; the existing integration test verifies both arrival orders, repeat imports, stopped containers, tag-only evidence, and artifact tampering.
- Runtime attribution means the SBOM component inventory is associated with a running container image. It does not prove process-level package loading, host installation, application reachability, or exploitability. Host/process/application/service attribution and Attack Graph/Planner consumption remain open.


## 2026-12-06 — End-to-end distro-aware OSV advisory research

- Core research now routes supported distro PURLs through an explicit ecosystem/name/version query instead of the generic PURL endpoint: Debian/Ubuntu use the distro-qualified Debian-family route; Alpine resolves an explicit `Alpine:vX.Y` release; RPM resolves the supported vendor ecosystem from namespace and release qualifier, or from explicit product-stream metadata for Red Hat/SUSE.
- Query grouping includes the resolved ecosystem, preventing components with different product streams from being merged into one lookup. The OSV adapter includes the resolved ecosystem and distro identity in its cache key and sends the exact package name and version to OSV.
- Returned advisories are still evaluated locally against the original component identity using the corresponding dpkg, APK, or RPM comparator. An advisory returned by OSV is not automatically considered applicable; unsupported package identity/range semantics and release conflicts remain `unknown`.
- Added adapter-level request-body tests for Rocky Linux RPM and Alpine APK, rejection tests for conflicting or unscoped RPM identities, and a research integration test proving that Core passes the resolved Rocky Linux ecosystem through the OSV client and annotates the advisory with local EVR applicability.
- The first CI attempt on `ebff080f` correctly stopped at Ruff because the new OSV import block was not ordered as configured; pytest did not run on that attempt. The import ordering was corrected in `1f2f7c70`.
- CI run [47695551820](https://github.com/pohib/us3fult00l/actions/runs/47695551820) completed successfully for `1f2f7c70d46c4fef27ba39b9b0e701d3e4ea2e8a`: Ruff passed, **746 tests passed with 3 warnings**, PostgreSQL schema downgrade/re-upgrade passed, fuzz-smoke and Windows installer passed, and both non-root Docker image builds passed. GUI packaging and scheduled fuzz campaign were skipped by workflow conditions.
- This completes distro-aware advisory lookup for the supported release identities; it does not complete RPM vendor backport/build provenance, source-RPM-to-binary-RPM mapping, remaining distro normalization, or proof that an advisory affects a running process/asset.


## 2026-12-06 — Explicit RPM source-package provenance from SBOMs

- Extended the normalized component record with `source_purls` and `source_component_refs`; the fields are part of the existing component observation payload and require no parallel persistence schema or database migration.
- CycloneDX 1.6/1.7 components may now retain a `source-distribution` reference only when it is a versioned RPM PURL with `arch=src` or `arch=nosrc`, matching the binary package's RPM namespace and distro qualifier. Earlier CycloneDX versions do not treat this reference type as standardized provenance.
- SPDX 2.2/2.3 `GENERATED_FROM` edges are retained from binary package to source package. The parser resolves the related SPDX package PURL and accepts it as an RPM source PURL only when package type, vendor namespace, source architecture, and distro qualifier are consistent.
- Negative tests cover non-PURL references, binary architecture references, missing source versions, mismatched vendor namespaces, mismatched/missing distro qualifiers, and the CycloneDX 1.5 version gate. Positive tests cover a binary RPM whose source package has a different package name, plus SPDX source-component reference preservation.
- The first CI attempt on `f88c356b` exposed a source-PURL namespace parser defect (the package type was parsed as the namespace); the regression test correctly failed. The parser was corrected to require the exact `pkg:rpm/<namespace>/<name>@<version>` path shape and the distro-binding tests were expanded.
- CI run [47696736685](https://github.com/pohib/us3fult00l/actions/runs/47696736685) completed successfully for `6bb0c886aeb4cc30d240eaf417ac2bc36030b691`: Ruff passed, **756 tests passed with 3 warnings**, PostgreSQL schema downgrade/re-upgrade passed, fuzz-smoke and Windows installer passed, and both non-root Docker builds passed. GUI packaging and scheduled fuzz campaign were skipped by workflow conditions.
- This captures explicit SBOM binary-to-source provenance; it does not yet query vendor advisories by source PURL, infer downstream/upstream aliases, verify Koji/build/signature provenance, or apply a source-package advisory to a binary RPM. Those remain open and must be solved with vendor-backed evidence.
- References: [Syft source-distribution PURL implementation](https://github.com/anchore/syft/commit/f46acb6e4c91b98efa4ea708208a3be9fdf63eca), [Red Hat SBOM guidance for RPM package relationships and build provenance](https://redhatproductsecurity.github.io/security-data-guidelines/sbom-details/).


## 2026-12-06 — Separate RPM source-package advisory research and verified CI

- Extended `ComponentAdvisory` with an explicit applicability subject (`component` or `source_package`) and the related SPDX source component reference when the mapping is unambiguous. Binary and source advisory records remain distinct even when OSV returns the same advisory ID for both package identities.
- Core now validates each source PURL again at the research boundary: it must be versioned `pkg:rpm/<same-namespace>/<source-name>@<source-version>`, use `arch=src` or `arch=nosrc`, preserve the binary's exact distro qualifier, use a supported release/product ecosystem, and have a numeric epoch. A conflicting binary PURL/component version blocks source lookup.
- Source OSV queries use the source package name and source PURL version rather than reusing the binary package name/version. RPM `epoch` qualifiers are incorporated into the exact query version and cache key; non-zero epoch is sent as `N:version-release`. The returned advisory is evaluated against a source-package view of the component and its own RPM EVR comparator.
- Source advisory applicability is explicitly scoped to the source package. It is not promoted to binary package applicability, runtime vulnerability confirmation, or vendor-fixed status. No SRPM-to-binary subpackage expansion or vendor build proof is inferred.
- Regression tests cover distinct binary/source queries, source EVR differing by epoch, duplicate advisory IDs retained as separate records, explicit SPDX source-reference retention, and rejection of mismatched vendor namespaces. OSV adapter tests verify epoch propagation into the request body and returned query version.
- Verified code commit `8466f4ac7bbf0383bd49a492bb645da3db8fe68d` with GitHub Actions run [47699535107](https://github.com/pohib/us3fult00l/actions/runs/47699535107): Ruff passed; pytest completed with **759 passed, 3 warnings** and **86% coverage**; PostgreSQL schema downgrade/re-upgrade, fuzz-smoke, Windows installer, and both non-root Docker builds passed. Scheduled fuzz campaign and GUI packaging jobs were skipped by workflow conditions.
- Vendor source-to-binary mapping, one-to-many SRPM subpackage affectedness, Koji/Peridot build identity, signed RPM/header evidence, vendor advisory lifecycle and fixed-build status remain open. Research confirms that vendor data must preserve per-binary product granularity rather than blanket-assigning every SRPM advisory to all generated binary packages.
- References: [Red Hat RPM build/SBOM provenance guidance](https://redhatproductsecurity.github.io/security-data-guidelines/sbom-details/), [Red Hat scanning vendor guidance for SRPM-to-binary granularity](https://redhatproductsecurity.github.io/security-data-guidelines/scanning-vendors/), [Rocky Linux official errata documentation](https://docs.rockylinux.org/latest/teams/rel_eng/errata/), and [OSV ecosystem advisory schema](https://ossf.github.io/osv-schema/).


## 2026-12-06 — Vendor RPM advisory/VEX source research

- Red Hat publishes two complementary public CSAF data streams: per-advisory CSAF files and per-CVE VEX files. The newer `vex-feed` is explicitly binary-RPM-aware; the per-CVE documents are organized under year directories as `cve-<id>.json`. The feed index and daily archive are separate distribution artifacts; do not download the multi-hundred-megabyte archive for a single component/CVE lookup.
- A VEX document carries a product tree with `product_name` CPE identities, `product_version` component PURLs, and `default_component_of` relationships. The vulnerability `product_status` arrays refer to the full product/component IDs derived from those relationships, not merely to a package name. Red Hat documents four relevant states: `fixed`, `known_affected`, `known_not_affected` and `under_investigation`. Fixed records can carry exact versioned RPM PURLs and `vendor_fix` remediation links to RHSAs.
- Binary expansion is essential: a single SRPM can generate multiple binary RPMs, and only some subpackages may contain the vulnerable code. The VEX feed can provide separate binary product IDs; when only an SRPM status exists or binary expansion is absent, APTT must retain source-package status without promoting it to every linked binary component.
- Red Hat product scope must also be resolved. The vendor guidance recommends matching product CPEs and component PURLs, then using product-tree relationships to establish the exact product/component pair. A matching RPM PURL without a matching product stream is insufficient.
- Rocky Linux documents Apollo as the system generating errata/updateinfo (RLSA/RLBA/RLEA) with Peridot build integration. Build completion, errata publication and availability in official repositories are separate lifecycle facts; a build-system hit alone must not be reported as a published security fix.
- Next implementation slice: a bounded per-CVE Red Hat VEX client and deterministic parser, followed by exact PURL+CPE+relationship correlation and vendor-status persistence. Rocky Apollo follows as a separate provider. No vendor status is inferred from upstream version or generic OSV source-package lookup.
- References: [Red Hat CSAF/VEX overview and feed locations](https://redhatproductsecurity.github.io/security-data-guidelines/csaf-vex/), [Red Hat scanning vendor guidance](https://redhatproductsecurity.github.io/security-data-guidelines/scanning-vendors/), [Red Hat RPM PURL conventions](https://redhatproductsecurity.github.io/security-data-guidelines/purl/), [Rocky Linux Errata/Apollo documentation](https://docs.rockylinux.org/latest/teams/rel_eng/errata/).

## CLI operator-workspace requirement — 2026-12-07

The product requirement is now explicit: APTT CLI must be a usable interactive operator workspace comparable in workflow capability to the planned GUI, not merely a large collection of commands and required UUID/JSON flags. The specification is in [docs/cli-ux-spec.md](cli-ux-spec.md) and is linked from the roadmap and README.

**Current implementation status:** the existing CLI is an argparse command interface with selected multiline paste input. It does not yet provide the interactive workspace, persistent human-friendly Project/Engagement context, guided campaign setup, searchable tool/operation pickers, or task workspace described in the specification. These are open implementation items; documentation does not count them as implemented. The explicit command interface remains important for scripts/CI and must remain supported.

The intended architecture is a presentation-only terminal workspace over shared application/Core services. It must not duplicate planner, task, policy, or persistence logic. The bare command may launch the workspace only when attached to a TTY; non-TTY use must remain deterministic and non-blocking. The workspace must not start the optional HTTP API.

CI run [47714545784](https://github.com/pohib/us3fult00l/actions/runs/47714545784) passed PostgreSQL schema migration/downgrade/re-upgrade, Windows installer checks, and fuzz-smoke. Its quality job failed at Ruff on `src/vre/storage.py:3723` (line length 110); pytest was skipped. This is corrected in the follow-up commit; full quality verification remains pending.


CI follow-up: run [47715160277](https://github.com/pohib/us3fult00l/actions/runs/47715160277) passed PostgreSQL schema, Windows installer, and fuzz-smoke. Quality reached pytest and reported **832 passed, 1 failed, 3 warnings**. The sole failure was the Stealth Strategy snapshot test creating a default scoped Engagement without a Scope policy before creating a task; the fixture now explicitly uses unscoped mode because this storage test is isolating strategy snapshot/version behavior, not Scope enforcement. Full quality rerun is pending.


CLI-UX-1 implementation update: bare `aptt` now opens an initial interactive workspace only when both stdin and stdout are TTYs; non-TTY invocations retain argparse help and never block. The workspace supports Project selection/creation, Engagement selection/creation with independent assessment/operating/scope/impact choices, and read-only tool capability browsing. It calls existing storage and registry services and does not start the API. Active context is currently session-local and resets on exit; persistent context, Scope policy editor, Planner, task operations, and richer terminal UI are not yet implemented. Tests cover the menu exit path and initial Project/Engagement flow.


CLI workspace CI follow-up: run [47715647212](https://github.com/pohib/us3fult00l/actions/runs/47715647212) passed PostgreSQL schema, Windows installer, and fuzz-smoke. Quality stopped at Ruff because the tool-catalog summary line in `src/vre/cli/workspace.py:162` was 101 characters; pytest did not run. The line has been wrapped in the follow-up commit. Full CLI workspace test verification remains pending.


## Interactive CLI workspace verification — 2026-12-07

The CLI workspace foundation now has regression tests for the bare-command launch contract: a TTY on both stdin and stdout launches the interactive workspace; a non-TTY invocation prints help and does not prompt; explicit `--help` remains conventional and non-interactive. The tool catalog now supports filtering by name/ID/domain/action/platform/import format and an individual capability detail view. Details distinguish declared integration from an actual execution adapter and expose supported actions, platforms, formats, and limitations.

CI run [47715874948](https://github.com/pohib/us3fult00l/actions/runs/47715874948), commit `d371e71e21ddae2b7185f7afdddfde3b393c9d7d`, completed successfully: Ruff and pytest (**835 passed, 3 warnings**), PostgreSQL migration upgrade/downgrade/re-upgrade, Windows installer checks, property-based tests, bounded fuzz-smoke, and non-root container builds passed. GUI package/preview jobs and scheduled fuzz campaign were skipped by workflow conditions. The launch-contract and searchable-catalog changes described above are subsequent work and are not covered by that run until a new CI run completes.

The workspace remains a standard-library interactive baseline with session-local context. Persistent context, Planner and Task Manager workflows, progress/event/artifact views, and full CLI/GUI parity remain unimplemented; no readiness percentage increase is claimed.


## CLI persistent context — implementation added, CI pending (2026-12-07)

The interactive workspace now saves the selected Project and optional Engagement identifiers to a local configuration file and restores them on the next launch. Default paths use APPDATA on Windows and XDG_CONFIG_HOME (or ~/.config) on Linux; `APTT_WORKSPACE_CONTEXT_FILE` permits per-workspace isolation. Writes are atomic and POSIX permissions are owner-only. Startup re-resolves IDs against PostgreSQL and rejects stale or cross-Project Engagement references. The store contains identifiers only, not secrets or policy settings.

Regression coverage was added for round-trip persistence, clearing, malformed schema, invalid context shape, restore-on-launch, and clearing from the workspace. The PostgreSQL test isolation fixture now includes `test_cli_workspace`. This change is not yet CI-verified; no readiness percentage change is claimed. A shared application-level context service and explicit command equivalents remain open.


## Explicit context command interface — implementation added, CI pending (2026-12-07)

Added `aptt context show`, `aptt context use --project-id ... [--engagement-id ...]`, and `aptt context clear`. The commands share the interactive workspace context file. Selection checks Project existence and verifies that the optional Engagement belongs to the selected Project. Regression tests cover select/show, cross-Project rejection, and clear. The command surface is implemented, but the context logic is still wired at the CLI boundary rather than a reusable application service. CI for this combined change is pending; no readiness percentage change is claimed.


## Shared application workspace context service — implementation added, CI pending (2026-12-07)

Added `vre.application.context_store` and `vre.application.context.WorkspaceContextService`. Both interactive workspace restoration/persistence and `aptt context show/use/clear` now use the same application service. The service validates Project and Engagement ownership and repairs stale persisted Engagement references. Regression coverage added for selection/restoration, stale Engagement repair, and missing Project rejection. CLI compatibility exports remain in place. CI is pending; this is an interface foundation, not a GUI milestone or Core readiness increase.

## 2026-12-10 CWE cross-domain aggregation

- Deterministic CWE inference now aggregates the assessment domains represented by every finding contributing to a CWE candidate instead of inheriting the domain from the first matching finding.
- A candidate retains a specific domain only when all contributing findings resolve to that same domain. Mixed-domain or generic-source evidence falls back to the neutral `general` domain and its conservative alternative explanations; the individual source/finding provenance entries remain intact.
- Regression tests cover mixed-domain evidence, reversed finding order (same result and provenance set), and preservation of a specific domain when multiple findings share that domain.
- This prevents order-dependent domain labels and avoids applying domain-specific assumptions to aggregated evidence from unrelated assessment areas. It does not confirm the weakness or close the broader CWE Intelligence roadmap.

## 2026-12-10 CWE provenance identity

- CWE inference now emits a deterministic SHA-256-derived fingerprint when a source Finding has no stable finding ID. The fingerprint covers the source and finding context fields used for identity, while the provenance record stores only a short digest rather than duplicating potentially sensitive finding text.
- Distinct findings that share a host, port, and location no longer collapse into one provenance entry solely because the scanner omitted finding IDs. Exact duplicate evidence remains deduplicated, and sorted provenance remains stable when input order changes.
- Regression coverage verifies two distinct no-ID findings remain separate, raw description text is absent from provenance, and reversed input order yields identical output.
- Existing findings with stable IDs continue to use those IDs; no storage schema or readiness percentage change is required.

## 2026-12-10 CWE validation task lifecycle binding

- CWE hypothesis validation now requires every referenced task artifact to belong to a Task in the same engagement whose persisted lifecycle status is `succeeded`. Artifact existence and SHA-256 integrity alone are insufficient when its producing Task is still queued/running or has failed.
- The check is performed in the same transaction that validates the CWE hypothesis and applies to both manual creation in `validated` status and later lifecycle updates.
- Regression coverage rejects queued and failed Task artifacts, then completes a Task through the normal operator-start, dispatch, and completion transitions and verifies that its intact artifact can support validation. Cross-engagement and malformed-reference checks remain covered.

## 2026-12-10 CWE evidence-to-asset binding

CWE validation now checks more than artifact integrity, engagement ownership, and
successful Task completion. Each evidence Task target must also resolve to an explicit asset on the
canonical Finding record; mutable CWE hypothesis context cannot override that
identity. Exact host and URL-host matches are supported, as is an IP target
contained by an explicitly supplied CIDR.
Explicit finding ports are compared when the Task target also specifies a port.
Relative paths and unresolvable asset references are not treated as identity
proof. A successful Task against another host cannot validate the Finding.

This remains an evidence-provenance check, not an automatic vulnerability verdict:
the operator still supplies the validation rationale, confidence, and explicit
lifecycle transition. The Finding lifecycle remains independent.


## 2026-12-10 CWE evidence-to-Finding task lineage

Task artifact validation now requires an explicit immutable association from the
producing Task's input snapshot to the canonical Finding ID, using
`input.finding_ids`. Task creation validates that each referenced Finding
belongs to the same Engagement, normalizes IDs deterministically, and includes
the association in idempotency comparisons. CWE validation still independently
checks the Task's succeeded lifecycle, engagement ownership, canonical Finding
asset/target match, and artifact SHA-256 integrity.

This closes same-host cross-Finding evidence reuse: a successful Task against
the correct host is not sufficient if it was linked to a different Finding or
to no Finding at all. Tasks may link up to 100 Findings for shared evidence
collection. Existing Tasks without explicit Finding links remain usable for
ordinary work, but their artifacts cannot be used to validate a CWE hypothesis
until a new linked evidence Task is created.


## 2026-12-10 CWE contradictory-evidence lifecycle

CWE hypotheses now retain supporting and contradictory task-artifact references in
separate fields. Both evidence classes must resolve to successful Tasks explicitly
linked to the same canonical Finding, with matching affected assets and intact
artifact hashes. A hypothesis with unresolved contradictory evidence cannot enter
`validated`, even when supporting evidence is otherwise sufficient.

Changing the contradictory-evidence set requires an audit note. The update is
recorded in the append-only CWE hypothesis event stream, including same-status
events for evidence review decisions. An analyst can resolve a contradiction by
removing its reference with a rationale and audit note; the history preserves that
review action. The PostgreSQL migration adds a JSONB field with an empty-array
backfill for existing hypotheses. Cross-source correlation and automated
contradiction discovery remain separate follow-up work; APTT does not infer that
two unrelated observations contradict each other merely because they share a CWE.


## 2026-12-10 asset-scoped cross-source CWE correlation

The engagement API now exposes `GET /v1/engagements/{engagement_id}/cwe-correlations`.
It groups deterministic CWE indicators only when they resolve to the same
canonical host, port, and (when present) endpoint path. Hostless observations
are excluded rather than globally grouped. Scanner/parser aliases are collapsed
to a source family (for example, Nmap XML and JSON remain one source), so
repeated output from one engine cannot masquerade as independent corroboration.

The response reports the participating Finding IDs, source families, and
independent-source count. Two or more source families are labeled
`independently_corroborated` for triage only. This is not a validated state:
the endpoint does not change Finding or CWE lifecycle state, does not remove
missing-evidence requirements, and does not resolve contradictory evidence.


## 2026-12-10 CWE correlation in engagement follow-up planning

The read-only Engagement Follow-up Planner consumes asset-scoped CWE correlations and persisted hypothesis context. It emits separate CWE follow-up actions: single-source signals request independent evidence, independently corroborated source families request focused non-destructive root-cause reproduction, and hypotheses with contradictory evidence prioritize analyst disposition. The planner preserves hypothesis status/confidence and source provenance; correlation never validates a CWE, changes Finding lifecycle state, creates tasks, or creates Attack Graph edges. CWE actions remain separate from canonical evidence-gap task handoffs because they are triage guidance rather than verified task inputs.


## 2026-12-10 CWE follow-up to Core operation mapping

CWE follow-up actions now expose domain-specific candidates from the shared Core
operation registry. Web/API, network, source-code, container/Kubernetes,
identity, operating-system, cloud, mobile, wireless, database, firmware, and
general hypotheses map only to operations that exist in the registry. The
planner evaluates each candidate through the same deterministic operation
planner used by the API, so the response includes actual assessment-profile
compatibility, impact-policy outcome, required operator inputs, missing
verified evidence, and prerequisite-provider branches.

Candidate generation deliberately supplies no target, credentials, or claimed
evidence. It does not create or persist an operation plan, Task, approval, or
tool invocation. Every candidate requires explicit operator selection and a
separate call through the normal operation-plan and task-handoff lifecycle.
Unsupported or absent domains fall back to the generic vulnerability-review
operation rather than guessing a specialized workflow.


## 2026-12-10 CWE follow-up asset-context resolution

The Engagement Follow-up Planner now compares each correlated CWE host/path key
with assets explicitly linked to that Engagement. It prefers a unique exact URL
identity, otherwise resolves only a unique exact host identity. Multiple matches
are returned as an ambiguous candidate set; missing inventory matches remain
unresolved. URL matching includes the effective port and normalized path, while
host identities use normalized IP/IDNA values.

The result is context for operator selection, not an operation target: no target
input is populated and no operation plan or Task is created. The response
identifies the Engagement Scope mode and states that this read-only projection
does not evaluate Scope; the normal task lifecycle remains responsible for
rechecking the configured policy. This preserves unscoped engagements without
weakening explicit Scope enforcement.


## 2026-12-10 explicit Engagement asset binding for Core plans

Core operation planning now accepts an optional operator-selected `asset_id`.
The API resolves that identity only through the selected Engagement's asset
association and permits narrowly defined type-to-input contracts: network
inventory accepts IP/hostname/domain/host/network assets, web endpoint inventory
accepts URL assets, and the supported Kubernetes inventory/RBAC/audit/workload
operations accept Kubernetes cluster assets. Unsupported operation/asset
combinations are rejected; caller-supplied conflicting inputs are rejected
rather than silently overwritten.

The immutable plan request stores the selected asset ID and effective canonical
input, while the plan records an explicit `operator_selected` binding summary.
The existing Task handoff consumes the resulting plan context and still performs
the normal Scope and impact checks. No task or tool is created by planning.
Regression coverage includes successful network binding and handoff, asset type
mismatch, cross-Engagement asset rejection, conflicting input rejection, and
the Scope recheck marker.


## 2026-12-10 catalog-driven Core asset binding contracts

Explicit asset binding is now declared alongside each operation's input
prerequisite in the Core operation registry. The API no longer maintains a
separate operation-ID allowlist: it discovers the selected operation's
asset-compatible input contract from registry metadata, then applies the same
engagement-bound lookup, type validation, conflict detection, canonical input
persistence, and explicit operator-selection semantics.

Contracts currently cover network targets, web base URLs, Kubernetes cluster
identifiers, SBOM document references, post-access host references, and internal
network references. Inputs without a semantically safe asset identity (such as
finding/session references) remain unbindable until their corresponding typed
entities and validation lifecycle exist. This avoids treating arbitrary strings
or similarly named asset types as interchangeable. Catalog tests ensure each
contract is visible to clients and the API regression suite exercises bindings
across reconnaissance, source, Kubernetes, and post-access operations.


## 2026-12-11 forward operation transitions and explicit gaps

The Core Planner now recommends a downstream operation whenever the selected, ready operation is expected to produce evidence that satisfies one of its evidence prerequisites. A recommendation is no longer hidden merely because the next operation needs a different operator-supplied input (for example, an internal network reference after host inventory review).

Each forward candidate exposes both the compatibility-preserving list of remaining prerequisite keys and structured missing-prerequisite records with kind, key, and description. The projected status remains needs_prerequisites until every required evidence item and explicit input is present. Candidates remain advisory: operator selection is required, and planning does not create Tasks or execute tools. A regression test covers the new-input case and checks that the missing network reference and privilege evidence are surfaced separately rather than silently filtering out the transition.


## 2026-12-11 forward-transition policy compatibility

Forward operation recommendations now disclose the next operation's selectable
entry points, supported assessment profiles, expected evidence, and action
category. The projected status is evaluated against the current Engagement
assessment profile and execution impact profile in addition to remaining
prerequisites. A transition that is evidence-enabled but incompatible with the
current profile remains visible as `profile_incompatible`; it is not presented
as ready and is not silently discarded. Operator selection and normal planning
gates remain mandatory, and recommendations still create no Tasks or execute
tools.


## 2026-12-11 executable Worker capability contract

The tool capability registry now owns the explicit list of tools with concrete
Worker execution adapters. Worker queue claiming uses that same declaration,
and regression tests assert that every advertised executable adapter is
claimable and that no catalog-only/import-only tool is dispatched accidentally.
Adding a future adapter therefore requires updating the executable capability
contract and its dispatch/tests together; unsupported tasks remain queued.


## 2026-12-11 scope-gated HTTPX service discovery

The Worker now has a concrete ProjectDiscovery HTTPX adapter for low-impact HTTP
service discovery. It accepts one explicit HTTP(S) origin, whether its host is an
IP literal or DNS hostname, and rejects paths, credentials, query strings, and
fragments. Hostnames are resolved once; every distinct IPv4/IPv6 answer receives
an independent Scope decision for the same protocol and port. The hostname and
all pinned addresses are revalidated immediately before process creation, and
HTTPX receives bounded JSONL target/IP pairs so the original hostname remains
available for Host and TLS SNI without a second DNS lookup. The parser preserves
one observation per responding IP for a hostname, rather than collapsing all
responses into one URL record. The adapter issues one GET probe with redirects,
retries, and inherited proxy settings disabled. Response reads are capped at
1 MiB and the scanner uses one thread.

The adapter persists a low-impact Scope preflight decision and requires the
persistent execution-time Scope Gate immediately before launch, including the
origin port and HTTP/HTTPS protocol. Worker output is retained as raw JSONL,
stderr (when present), and normalized JSON. Valid observations become
engagement-scoped URL assets with unverified confidence and scanner
provenance; HTTP status, server headers, and technology labels are inventory
metadata, not vulnerability findings. Malformed output and non-zero exits fail
the Task without discarding captured artifacts.


## 2026-12-13 persistent Finding-to-service context in Attack Graph

The Attack Graph read model now includes persisted Finding-to-network-service
associations from `finding_asset_links`. Each association exposes the canonical
Finding ID/title/severity, linked Engagement asset, source provenance, confidence,
and exact-match evidence. The API's existing
`GET /v1/engagements/{engagement_id}/attack-graph` response therefore carries
these links without requiring clients to join raw storage tables.

Finding associations are intentionally projected as a separate
`finding_links` collection and counted as `finding_service_links`; they are not
converted into asset-to-asset graph edges and are never included in attack-path
evaluation. Foreign-Engagement and orphan-asset links are excluded by the
projection. The stored confidence remains `unverified`, and the evidence
continues to identify the exact IP/port/protocol match as contextual correlation,
not proof of reachability or exploitation.

Regression coverage verifies persistence-to-projection flow, source metadata,
Engagement/asset filtering, and that Finding links do not increase graph-edge
counts or confirm a hypothesized path. The broader Attack Graph remains
incomplete: identity/access-context relationships, privilege boundaries,
validated transitions, runtime component consumption, and a complete
evidence-driven path/impact workflow remain open.

## Follow-up Planner and Attack Graph context

The interactive Operator Workspace exposes a read-only Follow-up Planner alongside
the Attack Graph. It loads the Engagement's persisted evidence gaps, recommendations,
CWE hypotheses, canonical Findings, and evidence-derived graph projection.

CWE follow-up groups are derived from persisted Finding-to-CWE hypotheses and exact
Finding target metadata. Repeated observations from one source family are not counted
as independent corroboration. When a target can be resolved to a unique inventory
asset, the planner exposes that identity; ambiguous or absent matches remain explicit
and never become task targets automatically.

Finding-to-network-service associations are included as separate context on matching
CWE actions. They remain unverified associations, not Attack Graph edges or proof of
reachability. The Planner displays observed/validated relationship state and path
claim state separately. An operator may explicitly select a compatible Core operation,
provide its requested inputs, and save an immutable, hash-verified Core operation plan
snapshot. The saved request retains the originating CWE action, Finding identities,
correlated target key, and operator-supplied inputs; recent plan history is displayed
in the TUI. This handoff does not create a Task, authorize a target, validate Findings,
or mutate the Attack Graph. A later Task handoff must independently re-evaluate
prerequisites and pass the normal Scope, impact, approval, and audit lifecycle.



## 2026-12-13 operator-reviewed Core plan to Worker Task handoff

Task Manager now exposes a deliberate handoff from saved Core operation plans to
the existing Task lifecycle. The first executable mapping is
`web.endpoint_inventory` → HTTPX. Only a hash-verified plan with
`ready_for_analysis` status and an explicit absolute HTTP(S) base URL can be
submitted through this path; operations without a concrete Worker adapter are
rejected rather than creating tasks that cannot execute.

The handoff binds the Task input to the immutable Core plan ID, SHA-256,
operation ID, and entry point. It reuses the normal Task creation path, which
records a fresh Scope decision for `low_impact_discovery`, preserves the
Engagement operating mode and approval requirement, and applies the standard
idempotency contract. Manual-mode tasks remain `awaiting_operator`; the
handoff does not start, approve, dispatch, or execute the Task. HTTPX performs
its own execution-time Scope revalidation and pinned-address checks.

The initial adapter mapping is intentionally narrow. Network inventory,
vulnerability research, Kubernetes review, and other Core operations remain
plan-only until a matching executable Worker adapter and operation-specific
input/evidence contract exist. Tests cover successful HTTPX Task creation,
persisted plan lineage, Scope decision creation, manual operator gating, and
rejection of an operation without a Worker adapter.

## 2026-12-13 Core plan to Nmap Worker handoff

The operator-reviewed Core plan handoff now supports a second explicit operation
mapping: `network.service_inventory` to the existing bounded Nmap
`quick_tcp` Worker path. The operation is classified as `active_scanning`,
so a plan is only ready when the Engagement impact profile permits that action.
Task creation retains the immutable Core plan ID and SHA-256 lineage, uses the
normal Task Manager idempotency and persisted Scope preflight, and leaves the
Task in its ordinary operator/approval lifecycle. The Worker still performs its
own execution-time Scope revalidation. The TUI identifies the selected adapter
and target before requiring the exact `CREATE TASK` confirmation.

This does not introduce a new Nmap scan profile, broaden the Worker execution
surface, auto-start Tasks, or treat scan observations as validated findings.
Other Core operations remain unavailable for handoff until a matching Worker
adapter and end-to-end evidence lifecycle exist.


## 2026-12-13 Core plan to passive Subfinder Worker handoff

The Follow-up Planner can now prepare a `network.subdomain_enumeration` operation from an explicit root DNS domain. Task Manager exposes ready plans for the existing Subfinder Worker adapter and creates a `subdomain_enumeration` Task using `PASSIVE_COLLECTION`. The handoff normalizes the domain with the same Subfinder adapter rules used at execution, retains the immutable Core plan ID/hash and expected evidence, and relies on normal Scope preflight plus the Subfinder execution-time Scope recheck. The Task is not started automatically.

Subfinder observations remain unverified domain inventory evidence with raw JSONL provenance; this handoff does not imply DNS resolution, HTTP reachability, ownership, or a confirmed attack path. The change adds an operator-flow regression for task creation, idempotency, lineage, and the passive Scope action. It is not counted as verified until the full CI run passes.


## 2026-12-13 Core plan to DNSx Worker handoff

The Core operation catalog now exposes `network.dns_resolution` as a single-domain, low-impact DNS inventory step. Task Manager can hand a ready immutable plan to the existing DNSx Worker adapter after the operator confirms the handoff. The domain is normalized with the DNSx adapter before the Task is created; the normal Scope preflight and execution-time Scope recheck remain mandatory. The Task is not started automatically.

DNS answers are persisted as unverified inventory observations with raw JSONL provenance. This operation does not infer domain ownership, service reachability, vulnerability, or an attack path. The regression test covers operation readiness, Task creation, normalized target, action category, plan hash lineage, idempotency, and the persisted Scope decision.


## Core-to-Worker Nuclei handoff — 2026-12-13

The Core operation registry now exposes `web.vulnerability_scan` for one explicit HTTP(S) application URL. The Task Manager can hand a ready, immutable plan to the existing bounded Nuclei Worker adapter. Handoff validates and canonicalizes the planned URL, binds the Task target to the exact saved application context, requires an active-scanning Engagement impact profile, checks the plan's action category, and creates the Task through the ordinary Scope preflight path. The Task is not dispatched automatically; the operator must start it under the Engagement's Manual/Assisted/Automated policy.

At execution, the existing Nuclei service obtains a fresh Scope decision and its subprocess gate revalidates authorization before launch. The adapter limits the scan to one HTTP(S) target, disables redirects, and applies bounded rate, concurrency, retries, and timeout settings. Raw JSONL, normalized findings, and a report are retained with task provenance. Nuclei template matches remain scanner observations; the Worker does not claim exploitation or confirmed vulnerability status.

CLI Task Manager and the shared TUI handoff helper both recognize the operation. The shared helper also rejects a tool ID that does not match the operation's explicit adapter mapping, preventing a caller from substituting a different Worker. Regression tests cover entry-point compatibility, active-scanning classification, exact planned URL matching, plan lineage, Scope preflight, idempotent Task creation, and the requirement that handoff does not execute the scan.

**Verification status:** implementation and regression tests have been pushed to `main`; the CI run for the latest commit must complete successfully before this slice is reported as verified. This is an additional Core-to-Worker workflow mapping, not a basis for changing the overall readiness percentage.


## 2026-12-13 Nuclei resolved-IP service correlation

Finding-to-network-service association still requires an exact IP, port, and protocol match. The PostgreSQL correlation function now also accepts Nuclei's separately reported `raw.ip` when the finding URL or host is a DNS name. This allows hostname-based web findings to link to an Nmap-discovered `network_service` asset at the resolved address without guessing the port or creating a confirmed Attack Graph edge. The persisted association remains `observed_on_service`, `unverified`, and explicitly non-inferential. A regression test covers exact-port matching and a different-port non-match.


## 2026-12-13 Engagement Timeline evidence coverage

The Engagement Timeline now includes append-only Evidence Records and immutable Attack Path Claim creation events alongside reports, tasks, scope decisions, asset observations, and finding lifecycle changes. Evidence events retain outcome, source, artifact digest/size, supersession reference, observed timestamp, and context. Path-claim events retain the ordered relationship IDs, endpoints, and declared impact objective. A claim event deliberately does not freeze or imply a current path evaluation; operators must inspect the current evidence-derived evaluation separately. This makes post-access and lateral-movement evidence visible in the same engagement history without upgrading observations to validated transitions.


## Read-only post-access analysis — 2026-12-13

The Assets & Evidence workspace now derives a post-access review queue from operator-recorded Access Context metadata and engagement-scoped asset relationships. The operator selects one Access Context and explicitly runs the analysis. It considers active `observed` and `validated` records, skips expired/revoked/inconclusive contexts, and emits review hypotheses for privilege-boundary review, service inventory, application surface, name resolution, infrastructure/workload identity and authorization boundaries. Missing asset linkage is reported as a data-quality gap rather than an inferred path.

Every output is labelled `hypothesis` with `unverified` confidence. Existing relationship confidence and provenance are described in the basis; neither relationship adjacency nor an Access Context marked `validated` proves network reachability, privilege escalation, or a confirmed Attack Graph edge. The feature is read-only: it does not dispatch Tasks, run commands, open sessions, collect credentials, or change Scope. Independent operator validation remains required before an item can be treated as evidence or used to claim an attack path.

The pure derivation logic is in `src/vre/core/post_access.py`; the Textual workspace renders the results in a dedicated table. Regression coverage verifies active-state filtering, selected-context isolation, missing asset linkage, and that all derived items remain unverified hypotheses. This is a review foundation, not an automated lateral-movement or privilege-escalation engine.

## 2026-12-13 post-access evidence in Core follow-up planning

The engagement Follow-up Planner now consumes operator-recorded Access Context
records alongside the Engagement's asset inventory and observed relationships.
It emits the same conservative post-access review hypotheses used by the Assets
workspace and projects relevant hypotheses into existing Core operations:
`internal.environment_review` and
`privilege_escalation.path_review`.

Each suggested operation is evaluated through the Core operation registry with
the exact Access Context session reference bound as operator input. The Planner
does not claim the session-observation or internal-host-inventory evidence
prerequisites are satisfied merely because an Access Context exists. Candidates
therefore remain `needs_prerequisites` until canonical evidence is resolved
through the normal evidence lifecycle. Hypotheses remain `unverified`;
missing asset linkage is shown as a data-quality hypothesis and does not create
an operation candidate.

The Follow-up API exposes hypothesis and operation-candidate collections with
counts. The Textual Assets & Evidence workspace also renders the suggested
Core operations next to the selected Access Context analysis, including phase,
prerequisite status, and missing evidence keys. Selecting a candidate opens the
Core Planner and binds only the selected session reference as operator input;
the operator must still review and satisfy the missing prerequisites. No Task,
saved operation plan, remote session, or tool execution is created by this
projection. Operator selection, evidence resolution, immutable plan saving, and
normal Scope/impact/task gates remain separate steps.

Regression coverage exercises the pure Planner projection and the API response,
including active/expired context filtering, exact session binding, missing
evidence prerequisites, and the absence of automatic Task creation/execution.


### Canonical post-access evidence parity — 2026-12-13

Post-access operation candidates now resolve session observations only from
validated Evidence Records explicitly linked by the Access Context, bound to the
same Engagement and asset, and backed by a Task ID, immutable artifact ID, and
well-formed SHA-256 digest. Superseded records are excluded using the complete
Engagement evidence history; supersession references from another Engagement
cannot invalidate local evidence.

The API and TUI use the same candidate resolver. The TUI default loader requests
the full append-only evidence history rather than the storage listing's bounded
default page, so an older record cannot be treated as current merely because its
replacement fell outside the UI's recent-record window. The operation table
shows the verified record/task/artifact digest lineage, or an explicit absence
marker. Selecting a candidate transfers only its exact session reference into
Core Planner inputs.

Regression coverage checks full-history loading, Engagement-isolated
supersession, positive validated-evidence resolution, visible lineage, and
session-reference handoff. No candidate creates a Task, saves a plan, opens a
session, or executes a tool.



## Post-access Core handoff entry-point consistency — 2026-12-13

- Core operations registered with the wildcard entry point accept explicit contextual
  entry points such as `post_access_context` during Task handoff; operations with
  enumerated entry points remain restricted to their declared values.
- Selecting a post-access operation candidate in the TUI now sets the matching
  `post_access_context` entry point and preserves the exact Access Context session
  reference in the Planner inputs.
- The handoff still requires a saved, ready Core plan and explicit `HANDOFF`
  confirmation. It creates a Task only; it does not dispatch or execute it.
- Regression coverage verifies both wildcard acceptance and rejection of an
  unsupported entry point for an explicitly constrained operation.


## Core plan handoff integrity and evidence provenance — 2026-12-13

The shared Core-to-Task handoff boundary now independently recomputes the
canonical SHA-256 of the saved plan before creating a Task. It rejects plans
from another Engagement, mismatched operation/entry-point metadata, and plan
content whose digest no longer matches the stored digest. The storage getter
continues to perform its own integrity check; the handoff check is a second
boundary rather than an assumption that every caller used that getter.

Task input snapshots now retain the Core plan's verified evidence records and
expected evidence categories alongside the plan ID/digest, operation ID,
entry point, and operator inputs. This keeps the validated artifact lineage
available from the Task record without upgrading observations or changing
execution permissions. The handoff still creates a Task only; it never starts
the Worker or dispatches a tool.

Regression coverage checks evidence-lineage persistence, tampered-plan
rejection, cross-Engagement rejection, inconsistent metadata rejection, and
continued rejection of unsupported entry points. CI run `49138263880` completed
successfully across Quality, PostgreSQL schema, fuzz smoke, Windows installer,
and container build jobs.


## Task Manager Core lineage visibility — 2026-12-13

Task details now render the Core handoff as a dedicated provenance section in
addition to the immutable task input snapshot. The section exposes the saved
plan ID and SHA-256, operation and entry point, each verified Evidence Record
and artifact digest, the associated session reference, and expected evidence
categories. It explicitly states that creating the Task does not start the
Worker. The existing Task API already returns the complete structured input
snapshot, so no duplicate or divergent API lineage representation was added.

Regression coverage verifies that a post-access Task displays its complete
plan/evidence lineage and the non-dispatch boundary in Task Manager.


## 2026-12-14 — Worker artifact attempt provenance and handoff hardening

Worker-produced Task artifacts now persist the Task's execution attempt in
migration `0043_task_artifact_attempts`. The field is nullable for historical
artifacts because their attempt cannot be reconstructed reliably; no guessed
backfill is performed. New artifacts are bound to the attempt active when
their bytes are saved. The Core Planner's Task Results view exposes artifact
attempt and whether it is still the Task's current attempt. Semantic review
accepts only artifacts from the current attempt of a succeeded Task, and the
trusted evidence resolver independently rechecks this binding before
satisfying prerequisites.

The Task retry regression covers a partial artifact from a failed first
attempt and a complete artifact from a successful second attempt. Both remain
visible in the result history, but only the second can be reviewed. Post-access
Core handoff applies the same current-attempt and succeeded-Task requirements
to its source artifact. Expired-lease recovery records the Task attempt and
artifact-attempt snapshots in its append-only event; it still does not replay
an uncertain external side effect automatically.

Core Plan → Task handoff is idempotent for the same immutable plan and
idempotency key. Repeating an unchanged handoff returns the existing Task
without appending duplicate lifecycle events; reusing the key with a changed
target is rejected. This preserves the explicit operator handoff boundary and
does not start the Worker.

The latest verified green run above includes the attempt-bound artifact
storage, review rejection for stale attempts, lease-recovery snapshots,
idempotent handoff, and their API/PostgreSQL regressions. A subsequent
incremental change now also returns the artifact attempt in review responses
and history/grants and renders it in the TUI review-history panel. That
incremental review-display change and its new API/TUI assertions are pending
verification in the CI run triggered by the current commits.

This hardening improves Task/evidence provenance but does not close the
broader evidence lifecycle, distributed Worker recovery, authenticated actor
identity, or full post-access execution workflow. Product readiness remains
36%; this audit entry is not a readiness-score adjustment.


## 2026-12-14 — Worker lease fencing and attempt-bound evidence

Worker-owned mutations now carry the immutable attempt number returned by
Task claim. The storage layer checks that attempt while holding the Task row
lock for artifact writes, lease heartbeats, and Worker finalization. The lease
monitor also compares the live Task attempt with the attempt it started
executing. A stable `worker_id` is no longer sufficient to mutate a Task
after it has been recovered and claimed again by a Worker using the same ID.
The regression simulates an expired first attempt, retries the Task, reuses the
same Worker ID, and verifies that the old attempt cannot write an artifact,
extend the lease, or complete the new attempt while the new attempt can finish.

The same provenance boundary now applies to evidence promotion. A validated
Evidence Record and a validated CWE hypothesis must reference an artifact
whose recorded attempt equals the Task's successful current attempt. The
Attack Path and Attack Graph evidence resolvers also fail closed for legacy
records whose artifact attempt is unknown or stale. Their checks use immutable
artifact hash/size metadata in bounded batches; graph evaluation does not load
large artifact bodies merely to check attempt provenance. Historical records
remain in the evidence history and are not rewritten or assigned guessed
attempt numbers.

The Core Planner review API and TUI additionally expose the artifact attempt
in review history and current evidence grants. Stale artifacts remain
inspectable but cannot be semantically reviewed or promoted to trusted
evidence. Core Plan handoff idempotency, lease-expiry snapshots, and
post-access source-artifact validation retain their separate checks.

**Verification status:** CI run
[49159558687](https://github.com/pohib/us3fult00l/actions/runs/49159558687)
passed Quality, PostgreSQL schema, Windows installer, fuzz-smoke, and
container-build jobs. It verifies the lease-fencing, Evidence/CWE promotion,
Attack Path legacy-evidence filter, review-history display, and their
regressions. Scheduled fuzz campaign and GUI packaging jobs were skipped by
workflow conditions; they are not reported as passed.

These changes close attempt-provenance gaps in the current Task and evidence
paths; they do not complete distributed scheduling, process isolation,
authenticated operator identity, or the full post-access lifecycle. Product
readiness remains **36%**.


## 2026-12-14 — Worker queue fairness and dispatch race handling

Worker selection now queries the globally oldest queued Task across the
registry-declared executable adapter set instead of iterating adapters in a
fixed priority order. The existing single-adapter `tool_id` filter remains
supported; the new `tool_ids` filter validates a bounded set of identifiers
and uses a parameterized SQL `IN` predicate. Migration
`0044_worker_queue_order` adds a partial ordered index on queued Tasks
(`created_at`, `task_id`) with `tool_id` included, matching the global
selection order without indexing terminal/running Tasks.

Dispatch-time policy/profile revalidation can invalidate the oldest queued
candidate after selection. The Worker now blocks that candidate with the
existing audited Task transition and continues to the next oldest candidate,
with a bounded maximum of 100 selection attempts per poll. If another Worker
wins the row-state race between candidate selection and dispatch, the stale
candidate is skipped and selection continues rather than leaving other
eligible adapters idle until the next polling cycle. Scope checks, impact
limits, idempotency, and the execution-time gates are unchanged.

Regression coverage proves that an older HTTPX Task is selected ahead of a
newer Nmap Task regardless of adapter declaration order, stale dispatch
candidates are blocked without stalling the queue, concurrent claims advance
to the next queued Task, and invalid/conflicting adapter filters are rejected.

**Verification status:** full green CI runs
[49290957520](https://github.com/pohib/us3fult00l/actions/runs/49290957520),
[49292416374](https://github.com/pohib/us3fult00l/actions/runs/49292416374),
and [49294341450](https://github.com/pohib/us3fult00l/actions/runs/49294341450)
verified the queue-order index and selection, blocked-candidate recovery, and
concurrent-claim recovery respectively. Each run passed Quality, PostgreSQL
upgrade/downgrade/re-upgrade, Windows installer, fuzz-smoke, and container
build/execution checks. GUI build/package jobs and the scheduled fuzz campaign
were skipped by workflow conditions. These queue and Worker hardening changes
do not complete distributed scheduling, process isolation, authenticated
operator identity, or the full post-access lifecycle. Product readiness
remains **36%**.


## 2026-12-14 — TUI translation key disambiguation

Task handoff priority options now use context-specific translation keys
(`Low priority`, `Normal priority`, `High priority`, and `Critical priority`)
so they do not collide with generic severity, relationship, or scan-timing
labels in the shared Russian translation dictionary. The generic translations
remain available to their existing screens. This avoids duplicate dictionary
keys (Ruff F601) without deleting or changing unrelated UI vocabulary.

The change is covered by the existing quality workflow; the latest verified
green run before this audit update is
[49303135633](https://github.com/pohib/us3fult00l/actions/runs/49303135633).
The follow-up cleanup commit is awaiting its own CI result. No product
readiness increase is claimed.


## 2026-12-14 — Repository-wide direction and duplicate-work review

A bounded source-and-test audit covered the repository tree, the Core operation registry and planner, trusted evidence resolution, asset/evidence models, Access Context and Attack Graph foundations, the Kubernetes parser/analyzers, and their test modules. This review changes the next implementation focus; it does not claim that every roadmap acceptance item has been re-audited line by line.

- Kubernetes already has a substantial implemented slice: normalized RBAC and privilege-path candidates, workload/ServiceAccount correlation, snapshot deltas, Audit Event correlation, controller audit chains, and bounded mutating-admission-webhook observations from allowlisted audit annotations. The webhook observation model deliberately excludes patch payloads and does not prove admission acceptance or field-level effects. Additional generic webhook/audit correlation would duplicate existing work; Kubernetes feature expansion is therefore paused unless a concrete uncovered requirement is found.
- The Core already has a multi-domain operation registry and a trusted resolver for network reports, web reports, SBOM reports, source-code/SARIF reports, and persisted Kubernetes assessments. Caller-supplied evidence labels remain untrusted. Remaining planner work is broader discovery/classification, verified task-artifact-to-evidence promotion across domains, richer domain providers and closed-loop coverage—not another isolated Kubernetes planner.
- Asset identities, observations and typed relationships exist, as do Access Context metadata, Evidence Records, Attack Graph projection and path-claim evaluation. These are foundations, not a live session/terminal/C2 subsystem or a complete post-access lifecycle. The 0% post-access readiness label describes the complete lifecycle gap and must not erase the implemented foundations.
- The next engineering sequence is to close the cross-domain Core/Planner gap: audit the existing asset and evidence contracts, implement a provenance-backed discovery/classification slice that reuses them, then connect verified Task artifacts and operation outputs to evidence-gap refresh and replanning. Only after those shared capabilities are exercised across multiple domains should domain-specific analysis be expanded.
- This direction follows the roadmap's dependency order (M7 before remaining M0–M6 work). It does not increase product readiness; new capability must pass Core, persistence, CLI/TUI, negative/boundary tests and CI before any percentage is revised.

The repository documentation was reconciled with the current runtime: the Worker has five bounded executable adapters (including Nuclei), and the existing PySide6 shell is transitional while the Tauri target remains deferred. The source inventory now distinguishes implemented Access Context/Attack Graph foundations from the still-missing live session and post-access lifecycle.


## 2026-12-17 — Worker completion to Core Planner feedback (partial M7)

A successful Core Worker Task now invokes `vre.core.operation_feedback.refresh_core_operation_candidates_after_task` after the Task completion transition has committed. The service is advisory and failure-isolated: an exception in planner refresh is recorded as a separate Task event when possible and logged; it never reverses the Task's succeeded state.

The refresh verifies the exact saved plan lineage (plan ID, SHA-256, operation ID, entry point), current Task attempt, Engagement ownership, and the plan-scoped Task-result/artifact integrity checks. It builds operation-specific input context from successful Core Tasks in the same Engagement without copying target inputs across operation IDs. Nmap and Nuclei report references are revalidated by the existing target-bound Evidence resolver. Accepted Task artifacts are loaded only through the append-only semantic-review resolver; unreviewed Subfinder/dnsx/HTTPX observations do not become trusted Evidence.

The deduplicated candidate projection is appended to the Task event history under `core_operation_candidates_refreshed`; failures use `core_operation_candidates_refresh_failed`. Event insertion is idempotent for a Task attempt, Engagement-scoped, and limited to the succeeded current attempt. The CLI stage `activity` view displays the latest refresh; the TUI Task Manager already displays the same Task event history.

**Not complete:** this does not enqueue follow-up Tasks, auto-approve them, or execute tools. The remaining M7 work includes policy-aware candidate-to-Task queueing, deduplication across already queued/running/completed Tasks, richer cross-domain resolvers and explicit continuation/resume behavior. The M7 orchestration roadmap checkbox therefore remains open. No readiness percentage change is justified by this partial integration alone.


## Task Operations expansion — 2026-12-24

- Added deterministic Task attempt history reconstruction from append-only lifecycle events and attempt-scoped artifact metadata; lease expiry is represented as an uncertain outcome rather than an ordinary failure.
- Added PostgreSQL-wide queue/lease aggregation and parity surfaces in API, CLI and TUI.
- Enforced operator acknowledgement and reason for retry transitions in persistent storage; retries are rejected for inactive Engagements and audit metadata is immutable.
- Validation: CI run [51467052334](https://github.com/pohib/us3fult00l/actions/runs/51467052334) passed, including 1,837 tests and non-root Worker TCP/UDP scan validation.


## 2026-12-25 — Finding-linked PoC operator Task lifecycle

Added a deferred operator Task for Finding-linked PoCs, bound to the immutable PoC revision, source SHA-256 and static validation. Success, inconclusive, failure and cancellation reconcile the Attempt and Task through a guarded, idempotent transition; generic Task lifecycle actions cannot bypass that binding. Engagement-scoped idempotency prevents cross-PoC key collisions and orphan Tasks. Evidence retains exact Attempt/Task provenance, and PoC events appear in Engagement Activity. CLI Shell, TUI and API expose the same workflow; no source code is executed and the Worker does not dispatch `poc_operator`.

Verification: CI run [51830414857](https://github.com/pohib/us3fult00l/actions/runs/51830414857) passed with 1,876 tests, Ruff, PostgreSQL schema, Windows installer, fuzz-smoke, non-root CLI/Worker container builds and TCP/UDP scan validation.


## 2026-12-26 — Diagnostic generation and CVE/CWE context assessment

Implemented deterministic HTTP status, response-header and bounded body-marker diagnostic source generation. The API persists generated source as immutable revisions with SHA-256, generator version, template parameters, validation contract and structured usage guide. Generation makes no network requests and never executes source. The generated script performs one operator-invoked GET, rejects credentials and redirects, uses default TLS verification and caps response reads at 64 KiB.

Added an API generation-context assessment that preserves independent CVE/CWE tracks, reports unresolved identifiers and required evidence review, and explicitly avoids inferring product versions, platform, prerequisites or exploitability. Exposed the generation flow through the regular CLI, CLI Shell and TUI.

Verification is tracked in CI run [51836269398](https://github.com/pohib/us3fult00l/actions/runs/51836269398). This slice does not implement vulnerability-specific source generation, exploit generation, public PoC source retrieval, runtime validation or sandboxed execution.


## 2026-12-26 — Public GitHub PoC discovery, review and import

Implemented a bounded public-source workflow across API, regular CLI, shared CLI Shell parser/dispatcher and TUI. Repository search uses GitHub repository metadata and CVE/CWE/product terms, returning unverified research leads only; it does not download source or infer applicability. Exact-file inspection accepts credential-free HTTPS GitHub blob/raw URLs, rejects redirects and unsupported hosts/extensions/path traversal, bounds timeout and response size, verifies UTF-8, captures repository/ref/path/fetch time and SHA-256, reads SPDX license metadata, parses Python syntax and reports selected static indicators without executing code. Unknown licenses and Python syntax failures block import. Import requires explicit source-content and license-review acknowledgements and persists an immutable imported revision with source, license, review and operator provenance. TUI supports repository search, exact-file preview and review acknowledgements. Source execution, repository archives, multi-forge support, license compatibility analysis and target applicability ranking remain unimplemented.


## 2026-12-26 — CWE-specific HTTP diagnostic generation pack

Expanded the generator to seven bounded HTTP templates, including CWE-79 reflected marker, CWE-693 browser security headers, CWE-614/CWE-1004 cookie attributes, and CWE-942 controlled CORS origin review. Matching CWE context is mandatory for each specialized template. Cookie values are never output; CORS uses a fixed synthetic Origin and does not infer data exposure; reflected markers are not XSS confirmation. API, CLI/CLI Shell and TUI preserve template/CWE/source/contract provenance. Generation remains offline and no generated source is executed by APTT.


## 2026-12-26 — Finding-context diagnostic generation workflow

Added a shared workflow to generate one immutable diagnostic PoC per supported CWE template from a Finding in its owning Engagement. Template selection uses only scanner-declared CWE identifiers and active finding-scoped CWE hypotheses; CVE context is preserved independently and never inferred into a CWE/template. Evidence references, unresolved context and source report provenance are captured in the generated revision. Unsupported CWEs and missing CWE-79 parameter names are reported rather than guessed. API, CLI/CLI Shell and TUI expose the workflow. Generated source remains operator-invoked; no target request or source execution occurs during generation.


## 2026-12-26 — Public PoC source applicability evidence assessment

Added deterministic source-claim versus target-evidence comparison for CVE/CWE identifiers, products, exact versions, platforms and prerequisites. The result preserves conflicts and missing evidence per dimension, reports a weighted evidence-coverage score with explicit non-probabilistic semantics, and never confirms applicability or exploitability. API, CLI, CLI Shell and TUI are integrated. Tests cover match, conflict, missing evidence, malformed and oversized inputs, API behavior, CLI dispatch and TUI rendering. Full version-range and vendor compatibility semantics remain future work.


## 2026-12-26 — Public PoC source review integrity and behavior analysis

Bound import acknowledgements to the exact reviewed SHA-256 and SPDX license ID, with re-fetch verification and immutable acknowledgement provenance. Added bounded line-level non-executing behavior indicators for eight language families. API/CLI/TUI source-review views expose the review findings; unsupported languages explicitly report not-run. Added TOCTOU, multi-language indicator and input-bound tests.
