# APTT current-state audit

**Audit date:** 2026-12-19  
**Repository:** `pohib/us3fult00l`  
**Branch:** `main`  
**Source audit base:** `bd1e4f1bd640f9dff587769937730188f0553ad7`  
**Latest CI:** run [50496625406](https://github.com/pohib/us3fult00l/actions/runs/50496625406) on HEAD `a202d4a6c84b7670cb9474629a2500198512c142` — completed successfully.

This audit supersedes the stale 2026-12-18 snapshot. The product roadmap remains authoritative for milestone scope and acceptance criteria. The CLI/TUI interaction inventory is maintained in [cli-ux-coverage.md](cli-ux-coverage.md).

## Repository and CI

- Recursive Git tree: 700 tracked files, including 282 Python files and 102 Python test files.
- Runtime persistence uses PostgreSQL; Alembic manages schema migrations.
- CI run 50496625406 passed Quality (full test suite and Ruff), PostgreSQL schema, Windows installer, fuzz smoke and container-build jobs on HEAD `a202d4a6c84b7670cb9474629a2500198512c142`. GUI packaging and preview jobs were skipped as intended. GUI packaging jobs remain intentionally skipped and are not part of this audit.
- The current HEAD is CI-verified; this does not replace physical-terminal qualification or clean-deployment workflow validation.

## Implemented architecture

- Shared Core/application services are consumed by CLI, Textual TUI, API and Worker paths.
- Persistent Projects/Engagements, Scope decisions, Tasks/events/artifacts, assets, findings, recommendations, Evidence, reports and Attack Graph foundations exist.
- All twelve lifecycle stages can be entered independently through CLI Shell and TUI Stage Hub. Independent entry does not mean every stage has a complete execution workflow.
- Core registry contains **23 operations** across eleven lifecycle stages. Engagement Setup is a workspace/setup stage and has no Core operation entry.
- Five Worker-backed integrations are implemented: Nmap, Subfinder, HTTPX, dnsx and Nuclei. Other catalog entries must not be described as executable adapters.

## Lifecycle stage maturity

| Lifecycle stage | Registered operations | Current maturity |
|---|---:|---|
| Engagement Setup | 0 | Partial — Project/Engagement workspace, Scope and settings flows exist. |
| External Reconnaissance | 5 | Partial — Nmap, Subfinder, HTTPX and dnsx execution plus import/analysis paths. |
| Vulnerability Research | 4 | Partial — CVE/CPE/package intelligence, source enrichment and Nuclei exist; full CWE intelligence and validation remain open. |
| PoC Engineering | 1 | Partial — PoC identity, immutable revisions and non-executing static validation exist; generation, repair and runtime validation remain open. |
| Initial Access | 1 | Foundations only — readiness review exists; exploit execution and confirmed Access Context/session workflows remain open. |
| Internal Reconnaissance | 6 | Partial — selected Docker/Kubernetes inventory and review exist; general session-bound discovery remains open. |
| Privilege Escalation Research | 1 | Partial — selected Kubernetes RBAC analysis and evidence foundations exist; host-specific verification remains open. |
| Persistence Research | 1 | Foundations only — evidence-based research exists; mechanism execution and restoration remain open. |
| Post-Exploitation Research | 1 | Foundations only — evidence review exists; session-bound actions remain open. |
| Lateral Movement & Pivot Research | 1 | Foundations only — candidate path research exists; validated pivot execution remains open. |
| Cleanup & Recovery | 1 | Foundations only — recovery review exists; cleanup execution and restoration verification remain open. |
| Reporting | 1 | Partial — report persistence, history and comparison exist; lifecycle-wide coverage reporting remains open. |

## CLI Shell and Textual TUI — Stage 1 UX audit

Implemented and source-verified:

1. **Operation details:** Shell and Stage Hub use the same adapter-generated preview. Worker-backed operations show tool, adapter, effective profile, exact argv, saved options and configuration route. Required inputs/evidence, assessment-profile compatibility, action category and expected Evidence are shown. Stealth Strategy remains separate from native tool flags.
2. **Operation configuration:** Shell `use operation [selector]` opens the operation's mapped tool profile. TUI Stage Hub's Tools action selects the same mapped tool and opens the shared editor. The shared editor exposes validated schema options, named presets and target-specific Nmap argv preview.
3. **Tool profiles:** schema v2 preserves schema-v1 active settings and adds named per-tool presets. CLI and TUI support preset list/save/activate/delete. Nmap exposes nine built-in scan profiles, TCP/UDP selection, ports, SYN, ARP discovery, OS/service/version detection, NSE, T0–T5, retries, host timeout, probe delay, packet-rate cap, source port and JSON-array additional argv tokens. Additional tokens are passed directly to subprocess argv, never through a shell; they cannot add positional targets or replace APTT-managed output arguments. Worker and preview use the same adapter command builder.
4. **Task workflow:** `task open` provides an arrow-key Task selector and displays Task details, attempts, normalized results, events/history and artifact metadata. The handoff guide distinguishes a created Task from a queued Task and shows native/Compose Worker startup, monitoring, results, artifact inspection, cancellation and retry. Explicit `run` queues the Task without a second confirmation.
5. **Dynamic Shell context:** the parser-backed Shell retains ordinary commands, subcommands, flags, help, completion, history and non-interactive dispatch. `use` opens stage/operation pickers, supports direct stage entry, tool configuration and `use back`. All twelve stage IDs remain reachable. TUI Stage Hub provides equivalent stage and operation navigation.
6. **Worker diagnostics:** timeout/cancel paths retain bounded partial stdout/stderr artifacts. Shell and TUI Task detail views inspect retained stderr and use a shared tool-aware diagnostic helper. The regression case for `192.168.1.103` verifies that a timed-out Nmap Task keeps both partial artifacts. Additional Shell/TUI tests check that Nmap's `Host seems down` stderr produces reachability/discovery guidance. No global timeout increase is used as a workaround.
7. **Read-only manual assessment:** `aptt manual [stage_id]` / `manual` uses the Core Planner and exact adapter preview, displays target, Scope mode, assessment profile and Stealth Strategy, and never starts a process. `manual submit` imports operator-supplied stdout and optional stderr through the shared assessment importer. Stdout-only, stdout+stderr and stderr-only diagnostic reports are persisted; recognized assets/findings receive Evidence records. TUI uses the same importer and now accepts stderr-only manual diagnostics.

The source-level CLI inventory currently counts **25 top-level command families and 90 nested subcommands**. See [the detailed CLI/TUI coverage audit](cli-ux-coverage.md) for per-family workflows and qualification evidence.

### Remaining Stage 1 exit gates before transitioning to M7

Stage 1 implementation is close, but it is **not yet declared complete**. Two external qualification gates remain:

1. **Physical-terminal qualification:** manually test CLI Shell and Textual TUI on supported Windows and Kali terminals, including keyboard-only navigation, narrow layouts, completion/history, color/NO_COLOR, Task selection and manual import. Hosted CI does not prove these device/terminal checks.
2. **Clean-deployment workflow:** run at least one real Worker-backed scan and one read-only manual-import workflow in a clean local PostgreSQL deployment. Verify persisted Task attempts, partial artifacts, normalized observations, Evidence and Planner follow-ups. The 192.168.1.103 case is an automated deterministic regression, not a claim that the user's live host was scanned during this audit.

The GUI is explicitly out of scope. Do not add GUI screens, controls, GUI-only business logic or a Tauri migration during Stage 1 or M7. GUI work resumes only after the standalone APTT product is complete.

## Worker execution and the reported timeout

- The reported `192.168.1.103` timeout has a deterministic regression: a simulated Nmap timeout retains partial XML stdout and stderr as Task artifacts, and the Task remains failed with its attempt/history available.
- Task detail views read the retained stderr artifact and present tool-specific diagnosis. Nmap timeout advice points to the selected profile, port set, reachability and packet loss; it explicitly avoids globally increasing every timeout.
- A live scan of the user's target was not performed as part of this source audit. The real local deployment still needs the clean-deployment qualification above.

## Tool configuration and Stealth Strategy

- `ToolOptionProfileStore` schema v2 stores a current profile plus named presets, validates schema-backed values, and migrates schema-v1 settings without losing active values.
- All five Worker adapters now declare schema-backed native options and resolve the same per-user saved profile during command construction. Operation preview and Worker execution delegate to those adapter builders, so both render/use the same effective argv. Nmap retains the broadest scan profile controls; Subfinder, HTTPX, dnsx and Nuclei expose native source, request, record-type, template and throughput options. HTTPX redirect following remains disabled to preserve single-origin DNS-pinning semantics.
- Stealth Strategy remains engagement-level assessment context. It is not silently translated into Nmap flags; actual native parameters are shown separately in the effective argv.

### Tool-profile parity gap

The profile store/editor infrastructure now has schema-backed native option
coverage across all five Worker adapters. Each adapter resolves its saved
profile inside the same command builder used by operation preview and Worker
execution. Adapter regression tests cover option validation and effective argv
for Subfinder, HTTPX, dnsx and Nuclei; Nmap's existing option and argv tests
remain in place. The latest CI run must pass before this code-level parity is
considered qualified. External clean-deployment and physical-terminal gates
remain separate.

## Read-only manual mode

The CLI Shell and TUI expose a manual workflow over the existing Core Planner and assessment importer. APTT proposes the command and expected context; the operator executes it independently and submits stdout/stderr or a file. APTT does not start a process in this mode. The shared importer stores report provenance, stderr hash/content in report diagnostics, normalized observations and Evidence records where the parser identifies assets/findings. Stderr-only output is represented as a persisted `manual_stderr` diagnostic report instead of being rejected as empty stdout.

## Milestone 7 boundary and transition estimate

The strategic roadmap order remains **Stage 1 CLI/TUI UX qualification → M7 → remaining required M0–M6 work in dependency-aware order → standalone platform completion → deferred GUI → optional M8**.

- Stage 1 has two remaining external qualification gates listed above. CI must also pass on the current HEAD after every subsequent change; the last confirmed successful full run is `50496625406` on HEAD `a202d4a6c84b7670cb9474629a2500198512c142`. After CI and the two external gates pass, the project can transition to M7 without waiting for GUI work or for all twelve lifecycle stages to become fully implemented.
- M7 itself is a large engineering milestone, not a small follow-up. At this audit snapshot its roadmap section contains **29 checked and 80 unchecked acceptance items**. The first M7 implementation foundations exist, but broad CWE intelligence, evidence-driven multi-domain hypotheses, unified CVE/CWE PoC lifecycle, diagnostic/exploit PoC generation and validation, and complete guided follow-up/resume remain open.
- Current M7 feedback foundations must not be described as full M7 completion: candidate refresh is not the same as complete, evidence-backed follow-up Task queueing, deterministic branching and resume.
- Do not use the historical README readiness percentage as a fresh estimate. Recalculate it only from the weighted roadmap criteria after the Stage 1 exit gates and milestone reconciliation are updated.

This audit does not create, rename, reorder or mark complete any Milestone. The roadmap remains authoritative.
