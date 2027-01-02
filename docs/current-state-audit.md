# APTT current-state audit

**Audit date:** 2026-12-31  
**Repository:** `pohib/us3fult00l`  
**Branch:** `main`  
**Audited code base:** `dc3bfca7af1fa2c9b7e69b47ddbd62593f628904`  
**CI:** [Run 52820851383](https://github.com/pohib/us3fult00l/actions/runs/52820851383) passed: Quality (including the full test suite and Ruff), PostgreSQL schema/migrations, Windows Installer, Fuzz Smoke and container build. GUI build/publish jobs and scheduled fuzz campaign were intentionally skipped.

The roadmap remains authoritative for milestone scope, acceptance criteria and delivery order. This document reports implementation evidence and must not redefine milestone gates.

## Repository and runtime

- Runtime persistence uses PostgreSQL; Alembic manages schema migrations.
- Shared Core/application services are consumed by CLI, Textual TUI, API and Worker paths.
- The Core operation registry contains **23 operations across eleven lifecycle stages**. Engagement Setup is a workspace/setup stage and has no Core operation entry.
- Five scanner Worker integrations are implemented: Nmap, Subfinder, HTTPX, dnsx and Nuclei. The dedicated `poc_operator` adapter executes explicitly acknowledged Finding-linked PoC Tasks. Other catalog entries are not executable merely because they are listed.
- All twelve lifecycle stages can be entered independently through the CLI Shell and TUI Stage Hub. Independent entry is not equivalent to complete stage execution.

## Lifecycle maturity

| Lifecycle stage | Registered operations | Current maturity |
|---|---:|---|
| Engagement Setup | 0 | Partial — Project/Engagement workspace, Scope and assessment settings exist; Engagement Activity now records PoC start/result events with immutable Attempt/Task provenance. |
| External Reconnaissance | 5 | Partial — Nmap, Subfinder, HTTPX and dnsx execution plus SBOM/scanner import and analysis. |
| Vulnerability Research | 4 | Partial — NVD CVE/CPE, CISA KEV, OSV package advisories, Red Hat CSAF VEX for supported RPM identities, public exploit-reference metadata, Nuclei, and persistent CWE hypotheses exist; broad applicability, CWE coverage and validation remain open. |
| PoC Engineering | 1 | Partial — typed PoC identities, operator-editable content-addressed revisions, static validation, independent CVE/CWE context, reviewed public GitHub source import, deterministic diagnostics and Finding-guided editable CWE/CVE templates are implemented. CLI Shell/TUI/API support local execution and explicitly acknowledged Worker queueing for Finding-linked PoCs; standalone PoCs run locally. The Worker verifies the exact source digest, streams redacted output, retains bounded process output with full-stream hashes/byte counts, and binds result/Evidence to the exact Attempt/Task. Sandbox isolation, broader vulnerability-specific proof logic, applicability ranking and dependency/runtime validation remain open. |
| Initial Access | 1 | Foundations only — readiness review exists; exploit execution and confirmed Access Context/session workflows remain open. |
| Internal Reconnaissance | 6 | Partial — selected Docker/Kubernetes inventory and review exist; general session-bound discovery remains open. |
| Privilege Escalation Research | 1 | Partial — selected Kubernetes RBAC analysis and evidence foundations exist; host-specific verification remains open. |
| Persistence Research | 1 | Foundations only — evidence-based research exists; mechanism execution and restoration remain open. |
| Post-Exploitation Research | 1 | Foundations only — evidence review exists; session-bound actions remain open. |
| Lateral Movement & Pivot Research | 1 | Foundations only — candidate path research exists; validated pivot execution remains open. |
| Cleanup & Recovery | 1 | Foundations only — recovery review exists; cleanup execution and restoration verification remain open. |
| Reporting | 1 | Partial — report persistence, history and comparison exist; lifecycle-wide coverage reporting remains open. |

## 2027-01-02 — GitHub Security Advisory enrichment and cross-scanner CVE identity

- Added a dedicated GitHub Security Advisories client queried by exact CVE ID. Responses are stream-bounded, normalized, cached, retried for transient failures, and rejected when malformed or unrelated to the requested CVE.
- GitHub affected-package identities and vulnerable-version ranges are retained as component advisories. A conservative comparator evaluates exact package/ecosystem matches for supported numeric npm, PyPI and Cargo/Crates.io versions; unsupported syntax, missing versions and identity mismatches remain unknown. Each component has a separate GHSA lookup state, and query budgets are bounded/configurable.
- Vulnerability candidates retain GHSA aliases and advisory provenance. GitHub severity/CVSS/summary/date fields fill missing metadata only; existing NVD values remain authoritative. Advisory presence never changes target or component applicability.
- Curated scanner/CPE product identity now covers additional application servers, databases, search/observability platforms, DNS, proxy, messaging and VPN products, with regression cases proving scanner aliases and CPE pairs resolve to the same canonical identity.
- Finding identity now merges the same explicit CVE identifier on the same host/port across scanner sources. Findings without a target remain source-specific, and findings without CVE IDs retain the existing scanner/template/path identity. Distinct targets and ports remain separate.
- GitHub and Exploit-DB requests use shared per-source pacing. Unauthenticated GitHub enrichment is capped to a smaller configurable per-run CVE budget; authenticated runs may use the higher configured budget.
- Vulnerability candidates expose an explainable 0–100 source-evidence coverage score with factor-by-factor contributions. The score is explicitly not a probability, target-applicability verdict, or exploitability assessment; KEV and public PoC metadata are labelled as context/unvalidated evidence.
- Regression coverage includes malformed and mismatched GitHub records, invalid query identifiers/limits, source enrichment precedence, and cross-scanner target-scoped CVE identity.
- CI qualification is pending for this source base. No weighted readiness change is recorded until the complete quality and integration workflow passes.

## CVE Intelligence — current implementation

The NVD/SBOM integration deliberately distinguishes a component criterion match from host applicability. The resolver also evaluates each container's complete NVD configuration tree only through high-confidence, non-inferred runtime-attribution edges created by the verified SBOM/Docker inventory resolver. Satisfied trees remain container-scoped candidate matches; incomplete inventories preserve unknown, and components from different containers are never combined. These assessments and their relationship IDs are embedded in generated PoC profiles. A positive vulnerable CPE criterion is retained as `candidate_match`; `host_applicability` remains `unknown` because current normalized SBOM component records do not establish host ownership. Do not interpret aggregate SBOM contents as a single host inventory.

The following is present in source and regression tests; it must be extended rather than reimplemented:

- NVD exact CVE lookup, CPE configuration-tree evaluation, bounded product/version keyword lookup and CVSS metadata preservation.
- Finding-linked SBOM/CPE evidence is explicitly component-level: a matching vulnerable CPE criterion is `candidate_match`, not a host-level `affected` verdict. Host applicability remains `unknown` until a trustworthy component-to-host relationship and complete host inventory are available; the full NVD configuration-tree evaluator remains available but is not run against an aggregate SBOM as if all components belonged to one host.
- CISA KEV enrichment, NVD exploit-reference metadata, GitHub repository search and Exploit-DB metadata lookup.
- PURL normalization and package research through OSV, including supported distro-specific package identities and affected-version evaluation.
- Red Hat CSAF VEX client/parser and conservative RPM package/product-stream applicability evaluation.
- Finding-linked PoC context resolution preserves scanner-declared CVEs and report candidate detail independently from scanner-declared/persisted CWE hypotheses. The context is retained in revision provenance and used by deterministic diagnostics and editable CWE/CVE request-template generation; reviewed GitHub source import and local/Worker execution are separate explicit workflows.
- Separate service/component lookup states for not attempted, completed, partial, failed and deferred; unknown applicability is preserved when identity or version evidence is insufficient.
- The Linux no-CVE follow-up in `follow_up.py` requests distribution/release and exact package revisions. A separate Windows host-inventory recommendation requests edition/build, installed application versions/publishers and hotfix identifiers, and is regression-tested; full integration of that Windows evidence into the no-CVE vendor-advisory/CPE/PoC coverage workflow remains open. These are read-only/operator-run evidence requests, not host vulnerability conclusions.

**CVE status:** the M7 requirement to preserve and continue the existing CVE definition/workflow is checked in the Roadmap. The implemented baseline includes NVD, CISA KEV, OSV, supported Red Hat CSAF VEX, public PoC metadata, service-level lookup states, and the Linux no-CVE follow-up plus Windows OS/build inventory guidance. This is not universal vendor coverage: Red Hat remains the currently integrated vendor VEX path. A dedicated GitHub Security Advisories source now enriches exact CVE records with GHSA aliases and advisory metadata; its initial implementation is awaiting CI qualification. Ambiguous/unsupported product identities remain unknown. Remaining M1–M3 work includes dedicated GitHub Security Advisory/vendor adapters, broader product identity normalization and distro backport handling, confidence/evidence scoring, CVE deduplication, and PoC-reference inspection/ranking. These are extensions of existing CVE Intelligence, not a missing greenfield engine; they follow the M7-first delivery order unless a concrete M7 dependency is identified.

## CWE Intelligence — current implementation

The following is already present:

- Deterministic CWE mapping and low-confidence, provenance-preserving hypotheses across selected web/API, network, identity/AD, Windows/Linux, mobile, wireless, cloud, container, source-code and firmware indicators.
- Persistent engagement/finding-scoped CWE hypothesis records and append-only lifecycle events in PostgreSQL.
- Report-ingestion materialization for explicit scanner CWE IDs and supported inferred candidates.
- Evidence-backed validation references resolved to immutable Task artifacts, including ownership and integrity checks.
- Structured component context, assessment domain, prerequisites, alternative explanations, missing evidence, confidence and validation guidance.
- CWE follow-up operation candidates in the existing Core Planner; CWE remains distinct from CVE and Finding status.
- A bounded, non-executing Django/DRF source-context helper correlates route-bound object lookup chains with local principal-to-owner evidence. Missing local ownership evidence produces only a low-confidence CWE-639 review hypothesis with explicit runtime gaps; this is not an IDOR verdict or a general-purpose SAST engine.
- CVE/CWE context is now resolved independently for Finding-linked PoCs and retained in immutable revision provenance; CLI and TUI can preview it without executing or retrieving source code.

**Remaining CWE work from the roadmap:** broader evidence-driven domain coverage; inherited/dynamic/cross-module Django/DRF authorization semantics and black-box/hybrid CWE-639 validation; stronger lifecycle states and domain-specific validation; and broader source/asset/Evidence correlation. PoC generation and execution are implemented as bounded shared-engine workflows; broader vulnerability-specific proof logic, target applicability ranking, dependency/runtime validation and sandboxed runtime isolation remain open. Finding-linked PoC revisions execute locally or through an explicitly acknowledged Worker Task; the Worker pins the exact digest, streams redacted/bounded output and binds Evidence to the exact Attempt/Task. Static validation remains separate from execution. APTT follows the scanner-first strategy in `roadmap.md`: it integrates specialist SAST/SCA/DAST tools and their output formats; its optional source-context helper is deliberately bounded and must not grow into a replacement for Semgrep, CodeQL or other dedicated scanners.

## M7 Core foundations
**2026-12-23 cross-domain Discovery operation contracts:** Core Discovery exposes evidence-intake and dependent review operations for mobile, Wi-Fi/Bluetooth, endpoint, cloud, database, IoT/firmware, and network-appliance assets. These are operator-supplied evidence workflows, not new parsers, provider connections, or executable adapters. Remaining work includes normalized evidence sources, persistent workflow state, client surfaces, and end-to-end qualification.

**2026-12-23 cross-domain Discovery operation contracts:** Core Discovery now exposes explicit evidence-intake and downstream review operations for mobile applications/devices, Wi-Fi/Bluetooth, Linux/Windows endpoints, cloud accounts/resources, database instances, IoT/firmware, and network appliances. Deeper reviews declare evidence providers and remain profile-aware; caller-supplied evidence labels alone cannot satisfy them. These are manual/operator-supplied evidence workflows, not new parsers, provider connections, or executable adapters. Remaining work includes normalized domain evidence sources, persistent workflow state, client surfaces, and end-to-end qualification.


| Component | Existing implementation | Remaining integration |
|---|---|---|
| Discovery | `core/discovery.py`, `core/campaign_discovery.py`, `core/discovery_service.py`, `core/discovery_diff.py`, CLI/API/TUI snapshot refresh/history/diff | Engagement-scoped Discovery composes classification, Attack Surface, per-asset workflows, coverage gaps, next actions and current Worker feedback. Immutable PostgreSQL snapshots use monotonic revisions, SHA-256 integrity checks and no-change deduplication; API/CLI compare historical assets, coverage and candidates, and TUI displays the saved revision. Full iterative collection/update and custom route lifecycle remain open |
| Classification | `core/classification.py`, provenance/conflicts/confidence | Coverage states and complete update lifecycle |
| Attack Surface | `core/attack_surface.py`, confirmed and hypothesis relationships | Full Discovery/Planner integration |
| Domain workflows | `core/surface_workflows.py` | Broader prerequisite-aware workflows |
| Planner | `core/planner.py`, prerequisites, evidence gaps, forward/backward candidates and CWE follow-ups | Evidence-driven multi-domain iterative planning and parallel branches |
| Worker feedback | `core/operation_feedback.py`, verified result-to-candidate refresh, source-attempt validation, current-candidate handoff lineage and durable handoff history | Policy-aware automatic queueing, branch continuation, and cross-domain resolvers |
| Task handoff | `core/task_handoff.py`, immutable plan/source lineage, plan-level Task deduplication, PostgreSQL handoff history, live Task state, CLI/API/TUI visibility | Complete report-recommendation lifecycle and branch continuation |
| Campaign workflow | Engagement-backed active-stage selection; twelve per-stage status records; explicit start/complete/skip/reopen transitions; visit counts and append-only event history; CLI, CLI Shell, TUI Stage Hub and Campaign Discovery progress views | Standalone-work linking, custom route definitions, and full iterative route orchestration |

The M7 roadmap section currently has **31 checked and 80 unchecked acceptance items**. This is checklist progress only, not a weighted implementation percentage.

**2026-12-21 Worker-feedback freshness correction:** Campaign Discovery now consumes the authoritative current Task attempt already joined into Worker refresh-event rows. When callers omit a separate current-attempt snapshot, superseded refresh events are excluded instead of being projected as current follow-up actions. A regression test covers a successful refresh from attempt 1 after the Task has advanced to attempt 2. This corrects the existing feedback projection; it does not close recommendation-to-Task queue/resume.

**2026-12-22 Worker-to-Discovery integration:** Successful Core Worker completion now triggers a second, read-only Campaign Discovery projection after the trusted evidence/planner refresh. It reuses engagement-scoped assets, observations, relationships, and stage progress; refreshes classification, Attack Surface, surface workflows, coverage gaps, and next actions; and stores a bounded projection (up to 200 coverage rows and 200 actions) in the append-only refresh event. Discovery projection failure is recorded as unavailable and does not change the successful Task outcome. No follow-up Task is automatically created or executed; operator selection and normal Task policy remain required.

**2026-12-22 reviewed-artifact feedback:** Accepting or rejecting a current-attempt Core Task artifact now starts a new idempotent feedback revision for that review. The Planner re-resolves the current accepted-artifact set and the Campaign Discovery projection is rebuilt and appended to the Task event history. This avoids the previous one-refresh-per-attempt limitation: evidence reviewed after the initial Worker completion can update the durable follow-up view without rewriting prior events. Revisions remain bound to the succeeded Task attempt; no Task is auto-queued or executed.


**2026-12-23 persistent Discovery revisions and cross-client lifecycle:** Migration 0050 adds an engagement-scoped append-only campaign_discovery_snapshots table. Snapshots are JSONB content-addressed with SHA-256, capped at 5 MB, allocated under an Engagement row lock, and deduplicated when the latest snapshot is unchanged. Read APIs verify the stored digest; history listing returns bounded metadata rather than loading every full snapshot. The shared refresh_campaign_discovery_snapshot service composes only the selected Engagement's assets, observations, relationships, reviewed artifact Evidence, current-attempt Worker feedback, handoffs, and stage progress. Worker completion now persists this snapshot after the existing Planner refresh; failure remains secondary and cannot undo a succeeded Task. CLI supports discovery refresh, show, history, and diff; API exposes refresh/latest/history/detail/diff; TUI saves each refresh and displays the immutable revision. Diff compares assets, coverage, next actions, Worker feedback and planner operations, with explicit counts/truncation and no action side effects. This closes persistent Discovery history and revision comparison, not the complete iterative collect/normalize/classify/plan/collect loop or automatic recommendation queueing.

## CLI Shell and TUI status

- `config` edits local workspace preferences (language, theme and output density); `settings` edits assessment settings (profile, operating mode, impact, Scope and Stealth Strategy). They are separate commands.
- Stage navigation uses `stage open <stage_id>` / `stages open <stage_id>`; the obsolete root `use` selector is not part of the current Shell grammar.
- `operations configure [operation_id]` opens the mapped Worker-backed tool profile. Stage operation previews expose inputs, evidence, adapter, effective profile and argv where an executable adapter exists.
- The Shell retains argparse commands, subcommands, flags, help, history and non-interactive dispatch. Live completion resolves supported Project, Engagement, Task, Operation, Plan, Finding, Recommendation, Asset, Relationship, Attack Path Claim, Evidence, Artifact, PoC, report, Kubernetes-analysis, CVE and CWE identifiers from the active or explicitly supplied Engagement; Task/Operation suggestions are stage-aware where applicable.
- The Stage Hub exposes all twelve stages, operation selection, durable campaign progress controls/history, stage activity, findings, tools, reports and related workspaces. Campaign discovery now displays asset coverage and next-operation candidates, opens a selected candidate in Core Planner, and keeps Task creation/execution separate. PoC workspace also previews independently sourced CVE/CWE context. This is navigation and visibility, not proof that all stages have executable adapters.

See [CLI UX coverage](cli-ux-coverage.md) for the interface inventory and [operator stage navigation](lifecycle/operator-stage-navigation.md) for stage routing.

## Delivery order and qualification

The authoritative strategic order is **M7 → remaining required M0–M6 work in dependency-aware order → standalone product completion, including GUI → optional M8**. The conflicting historical Stage 1 → M7 statement previously present in this file is superseded.

Physical-terminal qualification on supported Windows/Kali terminals and clean-deployment Worker/manual-import qualification remain release-quality tasks. They must be tracked, but they are not a reason to postpone M7 engineering. GUI work remains deferred until the standalone product is complete.

Do not infer completion from a navigation entry, catalog item, knowledge-base article, or candidate recommendation. Update this audit only when source, tests and CI evidence support the stated boundary.

**2026-12-22 durable Core handoff lifecycle:** PostgreSQL migration 0048 adds an engagement-scoped immutable link between a saved Core plan and its Task, including the original idempotency key and optional Worker-feedback source Task/attempt/candidate identity. The shared handoff service now uses a stable plan-derived Task idempotency key, validates the latest successful source snapshot at persistence time, rejects conflicting lineage, and returns the existing Task for repeat handoffs of the same plan. CLI `operations handoffs`, API `GET /v1/engagements/{engagement_id}/operation-handoffs`, and the TUI handoff notice expose the durable lifecycle. This is an explicit operator-selected handoff; it does not automatically enqueue or execute follow-up work. CI qualification is still pending.


**2026-12-22 lineage hardening:** source Worker feedback is now accepted only when the successful source Task's immutable `aptt_core_operation` record matches the referenced saved plan ID and digest, not merely when an event claims those values. Migration 0049 backfills handoff history from pre-existing Core plan Tasks so upgrades do not lose the old plan-to-Task relationship or create a second Task on replay. The handoff service also accepts the pre-0048 Task input shape when reopening those backfilled records. Full CI run 50930778666 passed, including Ruff, all tests, PostgreSQL upgrade/downgrade/re-upgrade, Windows installer, fuzz smoke, and non-root container build/scan validation; GUI builds remain intentionally skipped.


**2026-12-22 cross-interface provenance:** `resolve_worker_feedback_candidate` is the single validator used by CLI plan creation, the API operation-plan endpoint, and TUI plan persistence. It requires the latest successful source Task attempt and exact candidate identity, then resolves the immutable source-plan ID/digest. TUI keeps the source reference while an operator reviews the plan; API stores only the canonical resolved lineage. Stale candidates are rejected before saving. Full CI run 50933704497 passed (Ruff, full tests, PostgreSQL migrations, Windows installer, fuzz smoke, and non-root container build/scan validation; GUI jobs skipped).


**2026-12-23 protocol coverage follow-up:** For each up host, follow-up planning distinguishes TCP and UDP coverage independently. When one transport is absent from imported evidence, it emits a bounded, target-specific operator recommendation for that transport only; the no-fingerprint TCP command profile remains unchanged, and the UDP top-20 suggestion does not imply a scan was executed. Missing transport evidence remains unassessed rather than being interpreted as no exposed services.

**CWE integration:** Mobile, wireless, endpoint, cloud, database, IoT/firmware, and network-appliance CWE hypotheses now resolve to the matching domain evidence-intake and review operations. The projection preserves the existing unconfirmed hypothesis state and does not create Tasks or execute tools.


## Task Operations update — 2026-12-24

The Task Manager now exposes three additional operator capabilities across Shared Core, API, CLI, and Textual TUI:

- **Attempt history:** immutable lifecycle events are projected into per-dispatch attempts, with distinct succeeded/failed/blocked/cancelled/uncertain outcomes and artifacts grouped by attempt. The API route is `GET /v1/tasks/{task_id}/attempts`; the CLI command is `aptt tasks attempts`.
- **Queue observability:** PostgreSQL aggregates exact status and per-tool counts, queue depth, operator-waiting work, running tasks, active/expired leases, oldest queued age, and next lease expiry. The API route is `GET /v1/engagements/{engagement_id}/task-queue`; the CLI command is `aptt tasks queue`.
- **Reviewed retry:** failed/blocked Task retry requires explicit acknowledgement of possible external side effects and an operator reason. The reason and previous attempt are recorded in the append-only event; inactive Engagements reject retries; the next dispatch revalidates Scope.

Validation for source base `d33458285d4d5a445f417dc23012faa68d371d67`: 1,837 tests passed; Ruff, PostgreSQL migrations, Windows installer, fuzz smoke, and all non-root container build/scan jobs passed. The full twelve-stage product remains incomplete; Task Manager gaps include dependency-aware scheduling, bounded retry/backoff, distributed Worker capacity/health, robust process recovery after abrupt loss, and terminal/session management.


## 2026-12-25 — PoC operator Task lifecycle and Activity integration

- Finding-linked PoCs with a known host now create a deferred `poc_execution` Task with `tool_id=poc_operator`, exact revision/source SHA-256/validation lineage, and an `awaiting_operator` state. The Worker does not have a matching executable adapter and cannot claim this task.
- Operator-reported success, inconclusive, failure and cancellation finalize the Attempt and linked Task through a guarded storage transition that requires the exact already-finalized Attempt ID. Generic Task start, retry, dispatch, completion, failure and cancellation cannot bypass the PoC lifecycle.
- Result retries reconcile a Task left awaiting operator after an earlier partial transition; Evidence remains bound to the exact Attempt and linked Task. Idempotency keys are engagement-scoped and conflicting PoC requests cannot create orphan operator Tasks.
- API, CLI Shell and TUI expose the same lifecycle. The TUI no longer accepts a manually pasted Task ID. Engagement Activity includes PoC start/result events with revision, validation, source hash and Task provenance.
- CI run 51830414857 passed: 1,876 tests, Ruff, PostgreSQL schema, Windows installer, fuzz-smoke, non-root CLI/Worker container builds and TCP/UDP scan validation.
- Remaining PoC work is substantial: multi-forge source retrieval/review, target applicability ranking, vulnerability-specific diagnostic generation, exploit generation, dependency/runtime validation, bounded repair, CVSS workflow and sandboxed source execution are not implemented. GitHub repository search, exact-file inspection/import, license metadata and explicit source-review acknowledgements are now available. A deterministic HTTP diagnostic generator now covers status, header, bounded body-marker, CWE-79 reflection, CWE-693 security headers, CWE-614/CWE-1004 cookie attributes and CWE-942 CORS origin policy across API, CLI, CLI Shell and TUI; it persists immutable generated source, contract, provenance and usage guide without executing or contacting a target.


## 2026-12-26 — Diagnostic generation and context assessment

- Added deterministic HTTP status, response-header and bounded body-marker diagnostic source templates. Generation performs no DNS lookup, network request or source execution.
- Persisted generated source as immutable `generated_diagnostic` revisions with SHA-256, generator/version/template parameters, diagnostic validation contract and structured usage guide.
- Added `POST /v1/pocs/generate/diagnostic` and `POST /v1/pocs/context`. The latter keeps CVE and CWE independent, reports unresolved identifiers and required evidence review, and explicitly lists facts that must not be inferred.
- Added `aptt poc generate-diagnostic`; CLI Shell inherits the shared parser command; TUI exposes the templates and places generated source/contract/guide into the review editor.
- Tests cover deterministic output, input bounds, source syntax parsing, API persistence, context separation, CLI dispatch and TUI generation.
- The full vulnerability-specific generator, exploit generator, source retrieval/review, runtime validation, Worker execution and sandbox remain open. No weighted readiness increase is recorded until CI and the wider acceptance criteria are verified.


## 2026-12-26 — Public GitHub PoC source discovery and review

- Added bounded GitHub repository metadata search by CVE, CWE and product/research terms. Results are explicitly unverified research leads; no source is downloaded and no applicability is inferred.
- Added bounded HTTPS source inspection for credential-free GitHub blob/raw URLs and a constrained source-extension allowlist.
- Source retrieval rejects redirects, unsupported hosts, path traversal, non-UTF-8/binary content, unsupported file types, oversized responses and timeouts beyond 20 seconds.
- Captures canonical repository URL, owner/repository/ref/path, retrieval time, detected language and normalized source SHA-256.
- Retrieves GitHub repository license metadata; an unknown/NOASSERTION license is not importable.
- Runs Python AST syntax parsing and selected non-executing source indicators. These are review prompts, not safety or applicability proof.
- Import requires explicit source-content and license-review acknowledgements and persists an immutable `imported` revision with source, license, review and operator provenance.
- Integrated API, regular CLI, shared CLI Shell parser/dispatcher and TUI repository search, source preview and import workflow.
- Source execution remains disabled. Multi-forge support, license compatibility analysis, applicability ranking and vulnerability-specific generation remain open.


## 2026-12-26 — CWE-specific HTTP diagnostic generation pack

- Expanded deterministic diagnostic generation from three generic HTTP templates to seven total templates.
- Added CWE-79 reflected-marker diagnostics, requiring explicit CWE context, a bounded parameter name and an HTML-sensitive marker; raw reflection is not treated as XSS confirmation.
- Added CWE-693 browser security-header review for CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy and HTTPS-only HSTS.
- Added CWE-614/CWE-1004 cookie-attribute review for Secure (HTTPS only), HttpOnly and SameSite; generated output includes cookie names and missing attributes, never cookie values.
- Added CWE-942 controlled CORS-origin review using one GET with the fixed test Origin `https://aptt.invalid`; response headers are diagnostic indicators, not proof of data exposure.
- All templates require matching CWE context, produce immutable generated revisions with source SHA-256 and structured contracts/usage guides, and are exposed through API, CLI/CLI Shell and TUI.
- All generated scripts remain operator-invoked; APTT generation performs no network requests and no source execution.


## 2026-12-26 — Finding-context diagnostic generation

- Added a shared PoC Engine workflow that resolves the selected Finding through its owning Engagement and reads scanner-declared CWE identifiers plus active finding-scoped CWE hypotheses.
- Diagnostic template selection is explicit and deterministic: CWE-79 → reflected marker, CWE-693 → security headers, CWE-614/CWE-1004 → cookie flags, CWE-942 → controlled CORS origin.
- CVE context remains an independent provenance track and never selects a template. Existing report/evidence references and unresolved-context warnings are retained in each generated revision's source provenance.
- Unsupported CWEs are reported. CWE-79 generation requires an operator-supplied query parameter; the workflow never guesses a parameter name.
- One immutable Finding-linked diagnostic PoC is persisted per supported template. API, CLI/CLI Shell and TUI expose the workflow; generated source is not executed and no target request is made.


## 2026-12-26 — Operator-editable PoC authoring and exploit generation

Generated and imported diagnostic/exploit source can be edited in the TUI, the configured CLI editor, or through API revision creation. Saving edits appends a new SHA-256 revision and preserves all earlier source snapshots; execution attempts remain pinned to their selected revision. Finding-guided exploit generation now creates a bounded read-only CWE-639 HTTP proof or an editable exploit-development scaffold for other CWE contexts. This does not claim a working exploit for arbitrary CVEs/CWEs; broader vulnerability-specific templates, runtime validation, and sandboxed execution remain open.


## 2026-12-26 — PoC authoring, exploit generation and validation

- Generated/imported source remains operator-editable across CLI Shell, the regular CLI editor, TUI and API revision creation. Every save appends a SHA-256 revision; prior revisions and execution-attempt bindings remain intact.
- Finding-guided exploit generation now selects a bounded read-only CWE-639/CWE-863 object-authorization proof (single GET, no body read, no redirects, low-privilege credential supplied through an environment variable) and uses an editable implementation scaffold for unsupported CWE contexts.
- Diagnostic and exploit generation persist static validation against the exact generated revision. The TUI surfaces the validation status alongside the source editor; no source is executed and generation makes no target requests.
- Remaining gaps: broader vulnerability-specific exploit templates, applicability ranking, multi-forge source discovery, dependency/runtime validation, repair, CVSS, and sandboxed execution.
- Weighted readiness is reassessed to 54% overall; PoC Engine is 61% (12% weight), adding 3.24 overall percentage points from the previous 51.16% baseline.


## 2026-12-26 — Revision-bound validation after operator edits

- CLI `poc edit`, CLI Shell `poc edit`, TUI revision saves and the PoC revision API now trigger persisted static validation immediately after the new source revision is committed.
- Each result is bound to the exact revision and SHA-256. CLI/API return the validation payload; Shell/TUI show its status to the operator.
- Validation failure does not roll back or discard manually authored source. The operator can continue editing; the existing execution gate still requires validation tied to the selected revision.
- Source is never executed as part of saving or validating a revision.


## 2026-12-26 — Evidence-based public PoC applicability assessment

- Added a deterministic, offline comparison of source-declared CVE/CWE/product/exact-version/platform/prerequisite claims against operator-supplied target evidence.
- Every dimension returns an explicit matched, partial, conflict, missing-evidence or not-declared result. Conflicting product/version/platform claims are not averaged away.
- The weighted evidence-coverage score is explicitly not a probability, exploitability verdict or authorization decision. No target facts or version ranges are inferred; the result never marks applicability or exploitability confirmed.
- Exposed through `POST /v1/pocs/sources/applicability`, `aptt poc source applicability`, the shared CLI Shell parser and the TUI PoC workbench.
- Added tests for full matches, conflicting product claims, missing version evidence, empty claims, malformed arrays, input bounds, API response semantics, CLI dispatch and TUI rendering.
- This is a first transparent evidence-coverage assessment, not yet full target compatibility ranking; source-claim extraction, version-range semantics and vendor-specific platform matching remain open.


## 2026-12-26 — Evidence-based public PoC applicability assessment

- Added deterministic comparison of source-declared CVE/CWE/product/exact-version/platform/prerequisite claims with operator-supplied target evidence.
- Every dimension reports matched, partial, conflict, missing-evidence or not-declared. Conflicts are preserved rather than averaged away.
- The weighted evidence-coverage score is not a probability, exploitability verdict or authorization decision. Unknown facts and version ranges are not inferred; the result never confirms applicability or exploitability.
- Integrated API, regular CLI, shared CLI Shell and TUI; added tests for full matches, conflicting claims, missing evidence, malformed/bounded input and each client surface.
- Full compatibility ranking, source-claim extraction, version-range semantics and vendor-specific matching remain open.


## 2026-12-26 — PoC source review integrity and behavior analysis

- Public-source import now pins source and license acknowledgements to the inspected SHA-256 and SPDX ID; the re-fetch step rejects source or license changes after review.
- The CLI requires both reviewed values, API schema validates them, and TUI carries them from inspection into import.
- Immutable provenance stores the exact reviewed source hash and license ID.
- Added bounded non-executing behavior indicators for Python, PowerShell, Bash, JavaScript/TypeScript, PHP, Java, Go and C#. Results are line-level review prompts, capped at 100, and unsupported languages report not-run.
- These checks do not prove source safety, exploitability or target compatibility. Runtime execution remains separate and unimplemented.


## 2026-12-27 — Stage Hub PoC Workbench and unified execution

**Source base:** `f6777222288cbc59ad2052a8d1540d4655efa8aa`.

- Stage Hub opens the PoC Workbench with the active Engagement and selected lifecycle stage visible. A selected Finding is carried into the editor; its CVE/CWE identifiers are prefilled without overwriting operator-entered values.
- The TUI exposes a return path to Stage Hub and an explicit action to apply the selected Finding context. The existing TUI localization map includes Russian labels for the new workbench controls and context.
- CLI Shell `stage open poc_engineering` now opens the guided PoC workbench. `poc run` lets the operator select a revision, runtime, arguments, working directory and optional timeout without manually copying a PoC UUID.
- Added API `POST /v1/pocs/{poc_id}/run`: it selects an exact revision, validates the requested runtime, creates an acknowledged attempt, atomically claims the process slot, executes the source and persists the outcome and process output. Repeated idempotency keys cannot execute the same attempt again.
- CLI, CLI Shell, TUI and API persist captured process results through the shared PoC result path. Finding-linked runs create a `poc_execution` Evidence record bound to the exact attempt, revision digest and linked Task; output excerpts and full-output digests are retained. The source itself remains editable through new revisions.
- Static validation findings remain advisory and do not gate execution. The `written` PoC type can create an execution attempt; the operator may supply a runtime suitable for its source language.
- Remaining gaps at that 2026-12-27 point included Worker execution and output redaction; these were subsequently implemented. Current remaining gaps are sandbox isolation, cross-platform descendant-process supervision, richer vulnerability-specific proof logic and final physical-terminal qualification.
- CI verification for this source base is pending; this entry records implementation state, not a successful CI claim.

## 2026-12-27 audit delta — PoC templates and Workbench

The source-level audit and implementation now cover the following additional path:

- A reusable CWE template profile is derived from the same curated rules as CWE Intelligence and the Planner: identifier, label, knowledge-base reference, domain, validation guidance and required evidence.
- Every syntactically valid CWE identifier on a Finding receives its own template profile. Identifiers not present in the curated rules receive an explicit generic profile instead of being silently dropped.
- Every CVE identifier on a Finding receives its own template. Linked report candidates enrich it with description, severity, CVSS score/vector, affected state and public PoC references; an unresolved CVE still gets a distinct template carrying its identifier.
- The generator emits an editable Python request/reproduction harness with configurable URL, method, headers, body, expected statuses, response marker and timeout. It embeds the exact CWE/CVE profile, reads the response body and stores response metadata, digest and excerpt when run.
- Shared PoC Engine persistence creates a distinct editable revision for each identifier, with Finding/report/Evidence provenance, usage guide and static validation. CVE and CWE tracks remain independent.
- CLI command `poc generate-templates-from-finding`, CLI Shell stage guidance, API route `POST /v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-templates`, and the TUI PoC Workbench expose the same workflow. The TUI loads the first generated revision into the editor and retains the complete generated-template list and validation results in the workbench metadata panel; remaining revisions are selectable from the PoC table.
- The README now has a standalone PoC template generation subsection with the CLI and API entry points.

The generated request harness is an executable, editable starting point, not a claim that an arbitrary CVE exploit has been reconstructed from an identifier. Curated CWE guidance is reused; unknown CWE identifiers still receive a profile, but domain-specific proof logic for every possible CWE and CVE remains future work. Public PoC source discovery/import continues to be a separate reviewed workflow.

### CI findings carried forward

The completed run for `e1c6f037` had 1,972 passing tests and seven failures: five Shell workbench fixtures exposed an optional `engagement_id` attribute assumption, and two generator tests expected the authorization proof to inspect its response body. The Shell filter now uses a safe optional-field lookup; the generated proof reads the response body and reports its digest/excerpt. Ruff and the PostgreSQL schema job passed on subsequent snapshots. The latest full quality run must still be confirmed before treating this delta as fully verified.

### Remaining product-wide gaps confirmed in this audit

- Five scanner adapters (Nmap, Subfinder, HTTPX, dnsx and Nuclei) plus the separate `poc_operator` adapter are executable; catalog entries for other tools do not constitute integrations.
- Full vulnerability-specific exploit mechanics for all CWE/CVE classes, broad target/version applicability ranking, dependency/runtime validation, multi-forge source discovery and sandboxed PoC execution remain incomplete. Worker-mediated Finding-linked PoC execution is implemented and CI-tested.
- Post-access stages (sessions, privilege escalation, persistence, post-exploitation, lateral movement and cleanup execution) remain foundations/research workflows rather than complete operational lifecycles.
- GUI remains intentionally deferred; no GUI readiness is credited.
- The 12-stage Stage Hub provides entry and navigation but does not make every stage's operational workflow complete.



## 2026-12-27 — PoC generator plan enrichment

The CWE/CVE template generator now embeds a first-class `test_plan` into both generated source and the revision validation contract. CWE plans reuse the selected curated label, domain, validation guidance and evidence requirements; unknown CWE identifiers retain an explicit generic plan. CVE plans retain advisory description, affected-state, severity, CVSS, publication dates, KEV/public-PoC/validation/exploitation metadata and source references when present in the linked report. Generated scripts expose `--show-plan`, which prints the plan and exits without making a target request. The generator version is advanced to 1.1.0.

This improves operator context and differentiates each generated source by its own research plan, but it does not yet produce unique vulnerability-specific request logic for every CWE/CVE. The request harness still uses the common editable HTTP request/response interface. The next PoC milestone must turn curated CWE plans and reviewed CVE source references into dedicated reproduction implementations, rather than counting a profile-only difference as a completed specialized PoC.

The source audit also found and fixed two CI-breaking Shell issues introduced during the Stage Hub integration: an incorrectly indented help branch and an unused activity-projection variable. The PoC generator plan's Ruff line-length issue was also corrected. The full quality job is being rerun; this entry does not claim that tests have passed.


## 2026-12-30 — Documentation and CI qualification baseline

The source base for this audit is `463074892ebb021a57b72935b19a25b79d10d3b6`. CI run [52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579) completed successfully: 2,032 tests passed with 3 warnings; Ruff passed; PostgreSQL schema/migrations, Windows Installer, Fuzz Smoke and container build passed. The container job built the Python 3.15 runtime, CLI and non-root Worker images and exercised Nmap TCP/UDP operations from the Worker container. GUI build and publish jobs were skipped by design.

The only functional change after the preceding 56% readiness reassessment was PoC-output hardening: incomplete PEM private-key blocks are redacted through end-of-output before Task output/artifact persistence. This improves secret-handling robustness but does not satisfy a new lifecycle acceptance slice and therefore does not change the weighted readiness score. The score remains 55.96%, displayed as **56%**; the stage breakdown is maintained in [README](../README.md#project-readiness) and [roadmap](roadmap.md).

Documentation synchronization updates the source inventory, architecture, CLI installation boundary, PoC Engine, Worker operations, GUI deferral, Knowledge Base interface boundary and lifecycle traceability. The chronological implementation log remains historical; its top-level pointer directs readers to this audit for current state.


## 2026-12-30 — Cross-platform PoC process supervision and operator cancellation

The current source base is `cbbf39272c8c04d1b7657193d0e52015b8db86e8`. CI run [52614821037](https://github.com/pohib/us3fult00l/actions/runs/52614821037) completed successfully. Quality, PostgreSQL schema, Windows Installer, Fuzz Smoke and container-build jobs all passed; GUI build/publish and the scheduled fuzz campaign were skipped by design.

The post-baseline Worker/PoC changes close two operational gaps:

- **Cross-platform process-tree cleanup:** POSIX PoC execution starts a new session and terminates the process group on timeout/cancellation. Windows execution creates a new process group and uses `taskkill.exe /PID <pid> /T /F` to terminate descendants, with direct-parent termination as a fallback. Windows runtime command parsing preserves executable paths with backslashes and spaces. CI includes synchronous and asynchronous process-tree smoke coverage.
- **Operator cancellation across the queued lifecycle:** cancellation is observed while a Worker task is executing, the execution coroutine is cancelled, and the subprocess tree is stopped before the Worker confirms the Task cancellation. PoC Attempts are finalized consistently with the Task state. Lease-loss and Worker-shutdown paths retain available bounded partial output and avoid leaving an Attempt in `running`.

The Worker operations guide documents the cancellation state transitions and process-tree behavior. These changes strengthen reliability and lifecycle correctness, but they do not complete a new weighted product acceptance stage: general distributed Worker recovery/capacity management, dependency-aware scheduling, sandbox isolation, and post-access lifecycle execution remain open. The weighted readiness score therefore remains **55.96% (56%)**; no readiness credit is assigned solely for additional tests or platform hardening.
