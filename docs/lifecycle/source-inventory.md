# Lifecycle source inventory (DOC-01)

**Audit ref:** `main` at `463074892ebb021a57b72935b19a25b79d10d3b6`  
**Audit date:** 2026-12-30  
**CI qualification:** [run 52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579) — 2,032 tests passed; Ruff, PostgreSQL schema/migrations, Windows Installer, Fuzz Smoke and container build passed.  
**Purpose:** provide a bounded source inventory for the twelve lifecycle areas. This is not an assertion that every implementation path was exhaustively tested. The [current-state audit](../current-state-audit.md) is the concise source of truth for the latest status and product-wide gaps.

## 2026-12-30 implementation delta — PoC Worker and documentation qualification

This delta supersedes older source-inventory statements where the code has since advanced. It is a bounded audit of the current source paths and associated regression suites, not a claim that the whole subsystem is complete.

| Area | Existing source and tests | Verified boundary / remaining work |
|---|---|---|
| CVE research | `src/vre/research.py`, `src/vre/sources/nvd.py`, `cisa_kev.py`, `osv.py`, `redhat_csaf.py`; `src/vre/correlation/cpe.py`, `identity.py`, `purl.py`, `osv_applicability.py`, `redhat_vex.py`; `tests/test_research.py` and source-specific suites | NVD CVE/CPE/keyword research, CISA KEV, NVD exploit references, GitHub/Exploit-DB metadata, exact PURL/OSV package research and Red Hat RPM CSAF VEX are present. OSV and Red Hat VEX are not merely planned. Broader vendor support and explicit CPE identity coverage remain limited. The Linux no-CVE follow-up and a separate Windows OS/build/software/hotfix inventory recommendation exist with regression coverage; full Windows no-CVE vendor-advisory/CPE integration remains open. PoC source retrieval/review belongs to the shared PoC Engine lifecycle, not to the existing CVE lookup adapters. |
| CWE research | `src/vre/cwe_intelligence.py`, `src/vre/core/cwe_records.py`, report-ingestion persistence in `src/vre/storage.py`; `tests/test_cwe_intelligence.py` and CWE storage/API tests | Deterministic evidence-derived indicators, low-confidence hypotheses, selected multi-domain rules, provenance, alternative explanations, persistent lifecycle and artifact-backed validation exist. Broad domain coverage, complete Django/DRF object authorization, black-box/hybrid CWE-639 and complete PoC integration remain open. |
| CWE Planner integration | `src/vre/core/planner.py`, `src/vre/core/operations.py`, `src/vre/core/evidence_resolver.py` | Existing persisted CWE hypotheses and correlation produce follow-up operation candidates. These are planning candidates, not automatically created or queued Tasks. |
| PoC Engine | `src/vre/poc_engine.py`, `src/vre/core/poc.py`, `src/vre/worker.py`, `src/vre/tools/poc_execution.py`, PoC storage/API/CLI/TUI/Worker tests | Operator-editable content-addressed revisions, reviewed GitHub source import, deterministic diagnostics, Finding-guided CWE/CVE templates, static validation, local execution, and explicitly acknowledged Finding-linked Worker queueing exist. The Worker verifies exact revision digests, streams redacted output, bounds retained capture while preserving full-stream hashes/byte counts, and binds results/Evidence to the exact Attempt/Task. Broader vulnerability-specific proof logic, target applicability ranking, dependency/runtime validation and sandboxing remain open. |
| Discovery / classification | `src/vre/core/discovery.py`, `classification.py`; `tests/test_discovery.py`, `test_asset_classification.py` | Entry-point candidate selection and asset claims/classification foundations exist. Full iterative source collection, coverage states and update loop remain open. |
| Attack Surface / workflows | `src/vre/core/attack_surface.py`, `surface_workflows.py`, `campaign_discovery.py`; `tests/test_attack_surface.py`, `test_surface_workflows.py`, `test_campaign_discovery.py` | Confirmed and hypothesis relationships, per-asset workflow candidates, coverage gaps and a read-only campaign discovery snapshot are exposed in CLI/TUI. Full iterative collection/update, trusted Evidence aggregation and persistent campaign routing remain open. |
| Planner / feedback / handoff | `src/vre/core/planner.py`, `operation_feedback.py`, `task_handoff.py`; corresponding test modules | Prerequisite/evidence-gap planning, candidate refresh after Worker completion, and idempotent Task handoff from saved plans exist. Automatic follow-up queueing, durable recommendation lifecycle, branch resume and complete Campaign routing remain open. |

### CVE/CWE status rules

- CVE and CWE remain independent identities and lifecycles. A CWE does not manufacture a CVE; a CVE does not automatically prove a CWE.
- Scanner CVE IDs, CPE hits, OSV advisories, KEV membership and public PoC references are source leads/evidence with source-specific meaning, not host vulnerability confirmation.
- Red Hat VEX raw vendor status remains distinct from derived package applicability. Unknown, unsupported, conflicting or ambiguous states remain unknown.
- CWE indicator rules generate candidates with provenance and missing evidence; they do not confirm a weakness or replace specialist scanners.
- Existing implementations must be extended in place. Do not create duplicate CVE/CWE engines or a second Planner.
- Scanner-first is authoritative: integrate specialist SAST/SCA/DAST tools and preserve SARIF/SBOM/native artifacts. The bounded first-party source-context helper is optional enrichment, not a general-purpose SAST commitment.

### Documentation and delivery order

The Roadmap is authoritative. Strategic delivery order is M7, then remaining required M0–M6 in dependency-aware order, then standalone product completion and GUI, with optional M8 last. Physical terminal and clean-deployment qualification remain release tasks but do not defer M7 engineering. The stale Stage 1-before-M7 sentence in the previous current-state audit is superseded.

## Status vocabulary

- **Documented target** — required by the product definition; implementation is not established by this audit.
- **Implemented and verified** — source implementation and relevant tests/CI or explicit verification support the claim.
- **Partially implemented** — a limited subset exists; the boundary is stated.
- **Not implemented** — the relevant implementation surface was inspected and the capability is absent.
- **Unknown / not audited** — available evidence is insufficient to decide.

A status applies only to the named requirement, not to an entire lifecycle stage. A capability enum, navigation entry, knowledge-base article, or catalog record is not proof of executable functionality.

## Canonical lifecycle contract

The lifecycle is a set of twelve connected capability areas, not a mandatory linear state machine and not the development milestone sequence. An operator may enter at any stage if its prerequisites, engagement context, and required evidence are available. Stage completion never implies that the next stage succeeded.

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

The authoritative target definition is in [roadmap.md](../roadmap.md), especially the lifecycle and arbitrary-entry sections. The methodology reference is [ENGAGEMENT-ASSESSMENT-LIFECYCLE.md](../../knowledge-base/Methodologies/Penetration-Testing/ENGAGEMENT-ASSESSMENT-LIFECYCLE.md).

## Repository-wide implementation evidence

| Concern | Source evidence | Audit conclusion |
|---|---|---|
| Project and Engagement records | `src/vre/core/models.py`, `src/vre/storage.py`, CLI/API workspace commands | **Partially implemented** — persistent project/engagement records and engagement-scoped settings exist; this is not the complete assessment workspace model. |
| Arbitrary lifecycle entry | `src/vre/core/operating.py`, `tests/test_campaign_lifecycle_entry.py` | **Implemented and verified** for persisted entry-point selection/default behavior. It does not prove that every stage has an executable workflow. |
| Scope/action policy | `src/vre/core/scope.py`, `src/vre/tools/scope_gate.py`, storage/API/CLI callers, scope tests | **Partially implemented** — deterministic target/action decisions and queue/execution boundary integration exist for supported task paths. Scope action names do not prove that each action family has an executor. |
| Evidence and assets | `src/vre/core/assets.py`, `src/vre/core/models.py`, `src/vre/storage.py`, scanner parsers and evidence-resolver modules | **Partially implemented** — normalized scanner observations, source lineage, asset records/relationships, and selected immutable artifacts exist; a complete lifecycle-wide evidence graph is not established. |
| Findings and research | `src/vre/core/findings.py`, `src/vre/research.py`, `src/vre/correlation/`, `src/vre/sources/` | **Partially implemented** — scanner findings, CVE/CPE/package applicability and source enrichment exist; analyst validation and exploit/access state must remain distinct. |
| Deterministic planning | `src/vre/core/planner.py`, `src/vre/core/operations.py`, `src/vre/core/evidence_resolver.py`, `knowledge-base/00-KB-Core/COMMAND-GENERATION.md` | **Partially implemented** — evidence-gap projections and Core operation plans exist; they do not imply arbitrary task execution or LLM dependence. |
| Task orchestration | `src/vre/core/tasks.py`, `src/vre/core/operation_feedback.py`, `src/vre/worker.py`, `src/vre/tools/execution.py`, `src/vre/tools/*_execution.py`, `src/vre/tools/poc_execution.py`, task/worker tests | **Partially implemented** — PostgreSQL Task/Attempt lifecycle, five bounded scanner Worker paths (Nmap, Subfinder, HTTPX, dnsx and Nuclei), and a dedicated `poc_operator` adapter for acknowledged Finding-linked PoCs exist. Successful Core Task completion refreshes Planner/Discovery feedback. Automatic recommendation queueing, dependency-aware retry/backoff and robust host-loss recovery remain open. |
| Tool integrations | `src/vre/tools/registry.py`, adapter/execution modules, `docs/architecture.md` | **Partially implemented** — declarative catalog plus selected import/execution paths. Catalog entries are not proof of binary installation or execution support. |
| Access contexts, sessions, attack graph | `src/vre/core/access_context.py`, `src/vre/core/evidence.py`, `src/vre/core/attack_graph.py`, `src/vre/core/attack_paths.py`, PostgreSQL migrations `0037`–`0043`, API/storage/CLI surfaces and related tests | **Partially implemented foundations** — engagement-scoped Access Context metadata, evidence records, path claims/evaluation and graph projection exist. They do not provide a live terminal/session manager, C2/channel lifecycle, verified interactive-shell control, or complete post-access workflows. Never infer actual access from a finding, task result, or exploit attempt. |
| Reports/history | report models/storage, CLI/API history and comparison paths, report tests | **Partially implemented** — persisted reports/history/comparison exist; lifecycle-wide coverage and access/cleanup evidence completeness are target requirements. |
| GUI | `src/vre/gui/` transitional PySide6 shell; `docs/architecture.md` | **Partially implemented** — an early API-backed desktop shell exists without full workspace parity; Tauri 2 + React + TypeScript remains the target migration and is deferred. |
| CLI/TUI | `src/vre/main.py`, `src/vre/cli/tui.py`, `src/vre/cli/workspace.py`, `docs/cli-ux-coverage.md`, `tests/test_cli_tui.py` | **Partially implemented** — substantial CLI and guided Textual workspace exist, including a twelve-stage navigation catalog with arbitrary entry and explicit maturity labels; the catalog is navigation, not proof that each stage workflow is executable. Use the coverage inventory and [stage navigator guide](operator-stage-navigation.md) for workflow-level limitations. |
| API | `src/vre/api/app.py`, schemas and API tests | **Partially implemented** — optional local API exposes selected shared services; it is not a separate business-logic implementation. |

## Stage-by-stage source inventory

### 01 — Engagement Setup

**Target requirements:** create/select Project and Engagement; capture objective, assessment profile, operating mode, technical Scope mode/policy, execution-impact profile, lifecycle entry point, time/visibility strategy, targets, credentials references, and report expectations. Project and Engagement remain distinct; legal authorization is operator responsibility and must not be represented as a product-issued approval.

**Current evidence:** persistent Project/Engagement models and storage; CLI/API creation and status paths; persisted arbitrary lifecycle entry point; Scope policy history/decisions; campaign Stealth Strategy fields/history. Relevant tests include `tests/test_campaign_lifecycle_entry.py`, `tests/test_scope.py`, `tests/test_operating.py`, and application/CLI/API persistence tests.

**Status:** **Partially implemented** — core records, entry-point persistence, operating/impact settings and Scope foundations exist. Full setup coverage for every target requirement (notably complete target inventory, credentials references, engagement policy lifecycle, and reporting requirements) is not established by this audit.

**Milestone relationship:** foundation/workspace, Scope, and campaign configuration work across existing milestones; this stage is not a milestone itself.

### 02 — External Reconnaissance

**Target requirements:** passive and low-impact external asset discovery, DNS/domain/host/service/web surface collection, source attribution, deduplication, confidence, coverage gaps, and scoped follow-up planning. Distinguish discovered assets from authorized targets.

**Current evidence:** scanner parsers including Nmap, Masscan, WhatWeb, Nikto, Burp, Nuclei and other imports; normalized host/service/component models; asset inventory and observation lineage; network evidence; bounded Nmap, passive Subfinder, low-impact HTTPX, and single-domain dnsx execution paths; report/history and follow-up planning. Relevant paths include `src/vre/input/`, `src/vre/network_evidence.py`, `src/vre/core/assets.py`, `src/vre/tools/nmap.py`, and scanner/asset/planner tests.

**Status:** **Partially implemented** — multiple import/analysis paths, four bounded discovery execution paths (Nmap, Subfinder, HTTPX, dnsx), and a scoped Nuclei vulnerability-scanning path exist. A complete autonomous external asset-discovery workflow and executable adapters for most cataloged tools are not established.

**Milestone relationship:** intelligence collection, evidence correlation, scanner/asset coverage, and task integration contribute to this stage.

### 03 — Vulnerability Research

**Target requirements:** research CVE and CWE as distinct tracks; correlate product identity, exact version/build, CPE/PURL, vendor advisories, package backports, KEV, CVSS provenance, exploit references, contradictions, confidence, and missing evidence. CWE must not be converted into a fabricated CVE.

**Current evidence:** `src/vre/research.py`, `src/vre/correlation/`, `src/vre/sources/nvd.py`, `cisa_kev.py`, `osv.py`, `redhat_csaf.py`, `exploitdb.py`, `github_poc.py`; CVE/CWE knowledge-base workflows and correlation/source tests.

**Status:** **Partially implemented** — substantial CVE/CPE/package applicability and source enrichment exist. A complete CWE weakness research/validation workflow and all vendor/platform coverage remain outside what this audit can verify.

**Milestone relationship:** intelligence collection, evidence-based correlation, and PoC/exploit intelligence contribute; no one-to-one mapping.

### 04 — PoC Engineering

**Target requirements:** public PoC discovery and provenance; code/applicability analysis; diagnostic PoC generation; exploit PoC generation; user-authored/imported PoC lifecycle; syntax/dependency/static/runtime validation; bounded error analysis and repair; distinct diagnostic/exploitation/access outcomes; CVSS assessment; usage guide; immutable revisions and evidence lineage. Exploit PoC generation may be requested directly; a diagnostic PoC or CVSS score is not a mandatory prerequisite. Preserve the documented CIA-impact warning and separate Scope/policy enforcement at execution.

**Current evidence:** `src/vre/core/poc.py`, `src/vre/poc_engine.py`, `src/vre/worker.py`, `src/vre/tools/poc_execution.py`, PoC migrations, `tests/test_poc_engine.py`, `tests/test_poc_storage.py`, `tests/test_poc_api.py`, CLI/TUI and Worker regression suites. The implemented workflow includes public GitHub source review/import with exact digest/license acknowledgement, editable revisions, static validation, deterministic HTTP diagnostics, Finding-guided editable CWE/CVE request templates, local execution and Worker-queued Finding-linked execution.

**Status:** **Partially implemented** — source discovery/import, diagnostic and bounded template generation, operator editing, static validation, and local/Worker execution exist. Full vulnerability-specific proof logic, broad target applicability ranking, dependency/runtime validation, bounded repair, CVSS workflow and sandboxed execution remain open.

**Milestone relationship:** Milestone 3 (PoC and exploit intelligence) is the principal delivery dependency, with shared evidence, task, and reporting dependencies. It is not equivalent to this lifecycle stage.

### 05 — Initial Access

**Target requirements:** evaluate and validate an approved initial-access hypothesis; bind every attempt to Engagement, target, finding, PoC revision, Scope/action decision, impact profile, operator mode, task and evidence lineage. Distinguish diagnostic confirmation, exploit attempt, code execution, callback, and confirmed session/access.

**Current evidence:** Scope action vocabulary includes diagnostic validation and exploit execution; task orchestration and bounded Nmap execution exist. The architecture states PoC engineering and session/C2 management are future components. No complete initial-access execution and confirmed-session subsystem was established in this audit.

**Status:** **Documented target** for a complete workflow. Existing Scope/task primitives are shared foundations, not proof of initial-access support.

**Milestone relationship:** PoC Engine, task execution boundary, and future access/session foundations are prerequisites.

### 06 — Internal Reconnaissance

**Target requirements:** start from a confirmed Access Context; collect internal hosts, routes, services, identities, trust relationships, and environment metadata; resolve each discovered object against current Engagement Scope before further testing; preserve session/vantage provenance.

**Current evidence:** Docker and Kubernetes inventory import/analysis, Kubernetes audit/RBAC analysis, network parsers, and asset relationships support selected internal-environment evidence. No general session-bound internal reconnaissance workflow was established.

**Status:** **Partially implemented** — selected container/Kubernetes and network inventory analysis exists; session-driven host/internal network reconnaissance is not established.

**Milestone relationship:** asset/evidence foundations, selected scanner coverage, and future Access Context/session integration.

### 07 — Privilege Escalation Research

**Target requirements:** assess local/domain/cloud privilege boundaries from a confirmed identity/access context; model effective privileges, misconfigurations, prerequisites, evidence, and safe validation; distinguish a candidate path from a confirmed privilege transition.

**Current evidence:** Kubernetes RBAC parsing/analysis and related tests provide a bounded privilege-analysis slice; knowledge-base content covers Linux/Windows/AD/cloud techniques. Tool catalog entries and KB guidance do not establish APTT execution. No general host/domain privilege-escalation engine was established.

**Status:** **Partially implemented** — selected Kubernetes RBAC analysis and reference material; general session-bound privilege escalation research and confirmed transition tracking remain targets.

**Milestone relationship:** internal reconnaissance, identity evidence, tool adapters, and Access Context/session foundations.

### 08 — Persistence Research

**Target requirements:** assess persistence mechanisms and defensive visibility under explicit action policy; track candidate mechanism, validation, observed artifacts, telemetry, rollback/cleanup plan, and residual risk. Avoid treating persistence research as permission to establish persistence.

**Current evidence:** the Scope action vocabulary includes persistence validation; knowledge base contains endpoint/EDR/Windows/Linux defensive material. No dedicated persistence assessment domain service, task workflow, or persistence artifact lifecycle was established in inspected implementation paths.

**Status:** **Documented target** — reference material and policy vocabulary are not an implemented persistence workflow.

**Milestone relationship:** post-access identity/session context, action policy, audit/evidence, and cleanup dependencies.

### 09 — Post-Exploitation Research

**Target requirements:** perform bounded post-access research from an explicitly confirmed Access Context; separate metadata enumeration, privilege context, data access, collection, and impact; preserve minimization, redaction, provenance, operator visibility, and cleanup obligations.

**Current evidence:** task state machine and Scope vocabulary include post-access research; KB contains post-exploitation references. Architecture explicitly identifies session/C2 management and post-access lifecycle work as future components. No confirmed Access Context/session domain subsystem was established.

**Status:** **Documented target** — shared task/policy primitives and KB do not prove post-access operation support.

**Milestone relationship:** Access Context/session foundation and internal reconnaissance are prerequisites; reporting and cleanup consume its evidence.

### 10 — Lateral Movement & Pivot Research

**Target requirements:** model source and destination assets, identity/credential context, candidate versus confirmed path, route/tunnel/pivot context, Scope checks for every destination/action, evidence and audit lineage, and explicit cleanup of temporary routes/forwards.

**Current evidence:** asset relationship primitives and network/identity knowledge-base references exist; Scope vocabulary includes lateral movement validation. No dedicated attack graph, pivot/session manager, or lateral-movement execution workflow was established by the inspected source tree.

**Status:** **Documented target** — relationships and policy enum are foundations only.

**Milestone relationship:** internal reconnaissance, access/session context, identity analysis, task execution, and cleanup.

### 11 — Cleanup & Recovery

**Target requirements:** derive cleanup obligations from executed actions and created artifacts; track attempted/completed/failed/unknown cleanup separately; restore temporary configuration, tunnels, test accounts, files, services and other operator-created artifacts where applicable; preserve evidence and report residual state.

**Current evidence:** Scope action vocabulary contains cleanup; task cancellation/recovery primitives exist; Stealth Strategy includes recovery metadata. No general cleanup planner/artifact registry or recovery workflow was established in the inspected implementation.

**Status:** **Documented target** — cancellation and recovery metadata are not equivalent to cleanup execution and verification.

**Milestone relationship:** depends on task/artifact lineage and access/session/pivot workflows; feeds reporting.

### 12 — Reporting

**Target requirements:** generate evidence-linked reports at any lifecycle point; state scope and coverage, methods, dates, findings and confidence, CVE/CWE/CVSS provenance, evidence, limitations, task/access/impact states, cleanup outcomes, remediation and retest status. Explicitly disclose incomplete coverage and distinguish recommendation from finding and verified remediation.

**Current evidence:** report models and PostgreSQL persistence, CLI/API report generation, report history and comparison, engagement-scoped recommendation/finding state, evidence-linked reporting guidance, and report-related tests exist.

**Status:** **Partially implemented** — report persistence/history/comparison are verified product surfaces; full lifecycle evidence coverage, access/session graph, cleanup records, and all report templates remain target requirements.

**Milestone relationship:** cross-cutting consumer of all milestones and lifecycle records, not a terminal-only feature. Reports may be generated at any point and revised as new immutable snapshots.

## Explicit gaps and reconciliation notes

1. **Lifecycle entry point is not lifecycle execution.** The persisted `LifecycleEntryPoint` and its regression test prove selection/storage only. Each stage still needs its own prerequisites, operations, outputs, and acceptance tests.
2. **Policy vocabulary is not an adapter.** `ScopeAction` values such as exploit execution, post-access research, persistence validation, lateral movement validation, and cleanup define policy categories; they do not prove corresponding executable capabilities.
3. **Tool catalog is not execution coverage.** `src/vre/tools/registry.py` is declarative. The Worker has five bounded scanner integrations (Nmap, Subfinder, HTTPX, dnsx and Nuclei) plus the dedicated `poc_operator` adapter for acknowledged Finding-linked PoC Tasks; the remaining catalog entries are not executable by default.
4. **PoC execution is not sandboxing or access confirmation.** APTT now provides public-source review/import, editable revisions, deterministic diagnostic and bounded CWE/CVE template generation, static validation, local execution and acknowledged Finding-linked Worker execution. It does not provide broad vulnerability-specific proof logic, universal target applicability, dependency/runtime validation, sandbox isolation, or confirmed Access Context/session establishment.
5. **Current architecture versus target roadmap.** `docs/architecture.md` explicitly describes GUI, broader executable adapters, full lifecycle workspaces, PoC engineering, session/C2 management and optional LLM as future components. The roadmap is the product target; the architecture document is the current implementation boundary.
6. **Knowledge-base scope.** The KB supports operator research and interpretation; it does not create APTT runtime capabilities. OWASP ZAP content remains outside this workstream per the deferred sequencing decision.

## Milestone relationship (non-1:1)

| Development milestone | Lifecycle contributions (indicative, not exclusive) |
|---|---|
| 0 — Standalone foundation | Engagement Setup, shared persistence, Reporting foundations |
| 1 — Intelligence collection | External Reconnaissance, Vulnerability Research |
| 2 — Evidence-based correlation | External Reconnaissance, Vulnerability Research, Reporting |
| 3 — PoC and exploit intelligence | Vulnerability Research, PoC Engineering, Initial Access prerequisites |
| 4 — Research workspace | Cross-stage evidence/research workflows |
| 5 — Scanner and asset coverage | External and Internal Reconnaissance; selected platform analysis |
| 6 — Usability and integrations | Cross-interface lifecycle access |
| 7 — Guided follow-up reconnaissance | Evidence-gap planning across supported stages |
| 8 — Local LLM integration (optional/deferred) | Optional assistance only; no lifecycle stage depends on it |

This table describes dependency/contribution, not completion. Current milestone checkboxes and readiness snapshots must be read from the current roadmap and dated; historical percentages are not implementation evidence.

## Inputs to the next documentation task

DOC-02 should use this inventory to create the lifecycle overview and define shared contracts for Project, Engagement, Scope, Asset, Evidence, Finding, Recommendation, Plan, Task, PoC revision, Access Context, Session, Attack Path, Cleanup Artifact, Audit Event, and Report. Mark target-only entities explicitly; do not imply that every entity already has a persistent schema.


The 2026-12-30 audit and CI qualification supersede older dated snapshots in this file. For stage readiness and remaining gaps, use [current-state-audit.md](../current-state-audit.md); do not infer current behavior from historical notes retained below.
