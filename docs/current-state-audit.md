# APTT current-state audit

**Audit date:** 2026-12-18  
**Repository:** `pohib/us3fult00l`  
**Branch:** `main`  
**Audited HEAD:** `3954be13061888a3f4bc1043dc65d25c5a3ef12b`  
**Latest CI:** [run 50155647447](https://github.com/pohib/us3fult00l/actions/runs/50155647447) — completed successfully.

This is the current concise source-level snapshot. The detailed product requirements and Milestone acceptance criteria remain in [roadmap.md](roadmap.md); this audit does not create, rename, reorder, or replace Milestones.

## Repository and CI

- 694 tracked files in the recursive Git tree; 277 Python files, including 100 Python test files; 46 Alembic migrations; 29 Markdown files under `docs/`.
- CI run 50155647447: Quality, PostgreSQL schema, fuzz smoke, Windows installer, and container build **passed**.
- Fuzz campaign and GUI Windows/Kali packaging plus GUI preview publication were **skipped**. Skipped jobs are not passed.
- GUI packaging is intentionally not a release gate yet.

## Implemented architecture

- PostgreSQL is the runtime persistence backend; Alembic manages schema migrations.
- Shared Core/application services are used by CLI, Textual TUI, API and Worker paths.
- Persistent Projects/Engagements, Scope policies/decisions, Tasks/events/artifacts, assets, findings, recommendations, Evidence records, reports and Attack Graph/path foundations exist.
- All twelve lifecycle stages can be entered through the stage navigator; independent entry does not mean every stage has an executable workflow.
- Core registry contains **23 operations**. Five Worker-backed tool integrations are implemented: Nmap, Subfinder, HTTPX, dnsx and Nuclei.

## Lifecycle stage maturity

The operation counts below come from `src/vre/core/operations.py`; stage maturity follows the inspected source inventory and stage specifications. “Partial” means a useful subset exists, not that the stage is end-to-end complete.

| Lifecycle stage | Registered operations | Current maturity |
|---|---:|---|
| Engagement Setup | 0 | Partial — workspace, Engagement, Scope and settings workflows; no Core operation registry entry |
| External Reconnaissance | 5 | Partial — Nmap, Subfinder, HTTPX and dnsx execution plus import/analysis paths |
| Vulnerability Research | 4 | Partial — substantial CVE/CPE/package intelligence, source enrichment and Nuclei; full CWE research/validation and complete vendor coverage remain open |
| PoC Engineering | 1 | Partial — PoC identity, immutable revisions and non-executing static validation |
| Initial Access | 1 | Target foundations only — no complete initial-access execution/session workflow |
| Internal Reconnaissance | 6 | Partial — selected Docker/Kubernetes inventory and review; no complete session-driven internal recon |
| Privilege Escalation Research | 1 | Partial — selected Kubernetes RBAC analysis and evidence foundations |
| Persistence Research | 1 | Target foundations only — no complete persistence workflow |
| Post-Exploitation Research | 1 | Target foundations only — no complete post-access workflow |
| Lateral Movement & Pivot Research | 1 | Target foundations only — graph/path claims are not actual pivot execution |
| Cleanup & Recovery | 1 | Target foundations only — checklist/review is not cleanup execution and verification |
| Reporting | 1 | Partial — report persistence, history and comparison; lifecycle-wide evidence coverage remains incomplete |

The five Worker adapters are concentrated in External Reconnaissance (Nmap, Subfinder, HTTPX, dnsx) and Vulnerability Research (Nuclei). Other catalog entries may support import, analysis, planning or command guidance; they must not be described as executable adapters.

## CLI Shell and Textual TUI

Implemented: parser-backed command shell, prompt_toolkit history/completion, stage context, guided `run`/planning and Task handoff, task list/show/events/artifacts/results, stage guides, settings, tool profile editor, TUI workspaces and shared Core services.

Verified usability gaps requiring work:

1. Stage `operations` output identifies the Worker tool and operation metadata, but does not show the exact effective tool profile/flags/argv and an operation-level way to edit them.
2. Tool profiles are persisted per tool, with one saved option set per tool. There is no named preset library. Nmap has nine adapter profiles and schema options for `-sV`, `-sC`, `-O`, ports, retries, timing T0–T5 and NSE selectors; ARP discovery (`-PR`) is not exposed as a schema option. Arbitrary native flags are not safely supported.
3. The Shell task selector prints numbered choices but asks for the selection on a separate prompt line. The explicit task command family exposes `tasks show`; there is no dedicated Sliver-style `task open` picker.
4. Completion is based on argparse/NestedCompleter. A dynamic `use` command with an interactive popup of all available targets/operations/tools is not implemented.
5. After `run`/handoff, the operator needs an immediate, stage-aware operational guide: whether the Task was only created or queued, how the configured Worker is started, how to watch progress, inspect output/artifacts, diagnose errors, cancel and retry. Existing `guide` is a static stage command guide, not a complete per-handoff guide.
6. The current GUI is an early API-backed PySide6 shell. The documented Tauri 2 + React + TypeScript migration and full desktop workflow parity are not implemented. GUI CI jobs remain skipped.

## Worker execution and the reported timeout

`ExecutionLimits` defaults to 60 seconds. Nmap Worker overrides this for UDP/combined profiles (300 seconds) and `full_tcp` (3600 seconds); ordinary quick/top/SYN/OS/NSE paths use the default unless configured elsewhere.

In `SubprocessExecutor.execute()`, timeout handling terminates the process, cancels stdout/stderr reader tasks, and raises `ExecutionTimedOut`. It does not return a partial `ProcessResult`. The Worker therefore cannot persist the process output through its normal success path; the failure transition records the exception, explaining a failed Task with zero artifacts and no normalized result.

This is a confirmed implementation gap, not evidence that the target is unreachable. The fix must retain bounded partial stdout/stderr and tool diagnostics on timeout, cancellation and output-limit failure, preserve raw artifacts before parsing, and expose actionable tool-specific error summaries. Do not “fix” it only by increasing every timeout. Reproduce the reported local-target case and add regression tests.

## Tool configuration and Stealth Strategy

`ToolOptionProfileStore` validates schema-backed values, persists one profile per tool, and merges saved settings with per-run overrides. Nmap command construction supports nine profiles: `quick_tcp`, `top_tcp`, `syn_tcp`, `full_tcp`, `os_detection`, `nse`, `top_udp`, `common_udp`, `tcp_udp`. The current schema exposes service/version detection, default/custom NSE, OS detection, ports, retry limit and timing.

The Engagement Stealth Strategy is persisted and included in Core plans/Task snapshots. That does not mean every strategy field is translated into adapter-specific execution options. The operation workflow must show the effective values and clearly distinguish strategy context from actual Nmap flags. Add ARP discovery and other missing discovery controls through validated schemas and tests, not free-form shell strings.

## Read-only conversational mode

A complete APTT-native read-only assistant mode **does not exist**.

Existing building blocks:
- scanner output ingestion through file, stdin and multiline paste (`aptt analyze`);
- deterministic parsing/normalization and report persistence;
- Core Planner and evidence-gap recommendations;
- manual Evidence and artifact review;
- optional Open WebUI integration through the API, where an external LLM explains supplied scan output and suggests a next check.

Missing end-to-end loop:
1. enter Campaign or standalone context and choose a stage;
2. provide target, Scope/Unscoped mode, assessment profile, stealth and execution-impact settings;
3. receive a suggested command with rationale and expected output;
4. run it outside APTT and paste stdout/stderr or import the output file;
5. parse both successful output and tool errors;
6. persist observations/Evidence/Findings with provenance and confidence;
7. propose the next command based on the updated evidence;
8. continue without executing external tools from this mode.

Treat this as a separate read-only workflow over existing Core services, not as an LLM-dependent replacement for the deterministic Planner. It must not execute commands or change the external target; saving supplied evidence remains allowed.

## Milestones and readiness

The canonical Milestones are M0–M8 and their acceptance criteria remain in [roadmap.md](roadmap.md). The documented strategic order is M7, then remaining required M0–M6 work in dependency order, then standalone platform completion and the deferred GUI migration, then optional M8. Current M7 feedback foundations exist, but candidate refresh is not the same as complete, policy-aware follow-up Task queueing/resume; do not mark M7 complete from the current refresh event alone.

README's 38% figure is the last weighted estimate dated 2026-12-17. This audit has not recomputed the weighted roadmap, so 38% must be presented as a historical estimate, not as a fresh 2026-12-18 measurement.
