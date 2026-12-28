<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/IMG_9789.gif">
    <source media="(prefers-color-scheme: light)" srcset="assets/IMG_9788.gif">
    <img src="docs/assets/aptt-banner-light.gif" alt="APTT: Automated Penetration Testing Toolkit" width="100%">
  </picture>
</p>

# Automated Penetration Testing Toolkit (APTT)

APTT is being developed as a standalone platform for authorized penetration testing, with a shared Core, CLI, native GUI, local API, persistent engagement workspace, and pluggable tool integrations. The current implementation includes the CLI/API foundation and an early API-backed PySide6 desktop shell that is now transitional; the selected target GUI is Tauri 2 + React + TypeScript with the Python Core retained; the complete GUI workspace and end-to-end assessment lifecycle remain in development. **No LLM is required to run APTT.**

GUI packaging and preview publishing are intentionally disabled in CI until the standalone APTT product and its CLI/Core/Worker lifecycle are complete. GUI implementation and release qualification are deferred; no GUI preview package is currently promised. The GUI remains a future client of the shared Core.


## Install the `aptt` terminal command

The installer prepares the complete local runtime: system dependencies,
Docker/Compose, generated credentials, PostgreSQL migrations, API and Worker
services, and a health-checked CLI smoke test. After successful installation,
use `aptt` directly in the terminal.

**Kali Linux:**
```bash
curl -fsSL https://raw.githubusercontent.com/pohib/us3fult00l/main/scripts/install.sh | bash
```

**Windows 10/11 (PowerShell; Administrator may be required):**
```powershell
Set-ExecutionPolicy -Scope Process Bypass
irm https://raw.githubusercontent.com/pohib/us3fult00l/main/scripts/install.ps1 | iex
```

Debian/Ubuntu and macOS (with Homebrew) are also supported by
`scripts/install.sh`. See [the installation guide](docs/cli-installation.md)
for dependency handling, platform notes, troubleshooting, and update behavior.

Docker remains the local runtime for PostgreSQL and the Worker, but routine
CLI usage is simply `aptt <command>`. The Linux and Windows launchers quietly check that the runtime services are
running; they do not print Compose container summaries, rebuild images, or
rerun migrations on every command. Help flags (including subcommand help) run
without starting the application services.

**Update an existing Kali/Linux installation** (preserves `.env` and the
PostgreSQL volume):

```bash
cd ~/.local/share/aptt/app
bash scripts/update.sh
```

If APTT was installed as root, use `/root/.local/share/aptt/app` instead.
The updater performs a fast-forward-only Git update, refreshes the launcher,
rebuilds the runtime images, applies migrations, and restarts services. It
refuses to overwrite local changes and never deletes the PostgreSQL volume.

You can also update directly from the interactive CLI Shell: enter `aptt`,
choose **CLI Shell**, then run the built-in command:

```text
aptt> update
```

The Shell hands control back to the host launcher, runs the same
`scripts/update.sh` workflow, and reopens the Shell after a successful update.
This built-in is available only inside CLI Shell; ordinary one-shot commands
remain unchanged.

**Update an existing Windows installation** by rerunning the PowerShell
installer:

~~~powershell
Set-ExecutionPolicy -Scope Process Bypass
irm https://raw.githubusercontent.com/pohib/us3fult00l/main/scripts/install.ps1 | iex
~~~

The Windows updater performs a fast-forward-only checkout update, refreshes
the launcher, rebuilds the runtime image, applies migrations, and preserves
the existing `.env` and PostgreSQL volume. macOS uses the same dedicated
Linux updater command:

~~~bash
cd ~/.local/share/aptt/app
bash scripts/update.sh
~~~
The installer now checks Debian package status with `dpkg-query` and skips
`apt-get update` when all system dependencies are already present. It will
not modify or disable unrelated APT repositories. If a required package is
actually missing, repair or temporarily disable the failing third-party APT
source (such as an unavailable ZeroTier source), then rerun the installer.
The update rebuilds images and applies migrations once; subsequent `aptt`
commands do not rebuild or rerun migrations. For a retained database volume
whose role password no longer matches `.env`, use the safe recovery steps in
[PostgreSQL operations](docs/postgresql-operations.md); never delete the volume
to work around an authentication error.

## CLI and interactive workspace

**Independent stage entry is a core product requirement.** Operators can open any of the twelve lifecycle stages without manually creating a Project, Engagement/Campaign, or Task first. If no active assessment context exists, the TUI and CLI prepare the minimal internal context through shared Core services; they ask only for inputs required by the selected operation. Defaults are manual execution, the low_impact assessment setting, and unscoped mode (no target allowlist). These are defaults, not product-imposed action limits. Scope and impact decisions are advisory metadata; unscoped mode is not legal authorization. Campaigns remain optional and can later include standalone work without copying evidence or losing provenance.

The explicit CLI provides `aptt stages list` and `aptt stages open <stage_id>`, while CLI Shell provides `stage open <stage_id>` for direct stage-context entry and `back` to return to the global prompt. `aptt manual [stage_id]` provides read-only operator guidance. Manual mode proposes the exact adapter command but never launches it; `manual submit` imports operator-supplied stdout and optional stderr, saves report provenance and asset/finding Evidence, and displays follow-up recommendations. The TUI exposes the same flow from Core Planner. In CLI Shell, `config` edits local workspace preferences, `settings` edits assessment settings, and `operations configure [operation_id]` opens the mapped tool profile. After opening a stage, `aptt operations plan --operation-id <ID>` can resolve the active assessment and its lifecycle entry point without requiring the operator to copy internal IDs. The stage catalog is:
`engagement_setup`, `external_reconnaissance`, `vulnerability_research`, `poc_engineering`, `initial_access`, `internal_reconnaissance`, `privilege_escalation_research`, `persistence_research`, `post_exploitation_research`, `lateral_movement_pivot_research`, `cleanup_recovery`, and `reporting`.

Campaigns can be created or resumed without manually entering internal IDs:

```bash
aptt campaign start
aptt campaign list
aptt campaign open "Quarterly perimeter review"
```

Inside CLI Shell, enter `campaign` to start the guided flow. In the TUI Dashboard, **Start new campaign** opens the Project step and then the Engagement setup form; selecting an existing Project continues directly to campaign setup. Campaign creation persists the active workspace context. The default `scoped` mode evaluates targets and actions against a configured versioned Scope Policy when one exists. Decisions are recorded for audit and provenance but never gate an operator-selected action; no target is implicitly legally authorized.

The explicit command inventory, current guided-workflow coverage, and CLI UX completion criteria are tracked in [CLI UX feature coverage](docs/cli-ux-coverage.md) and [the interaction specification](docs/cli-ux-spec.md). The interactive workspace now guides scanner analysis from a file or pasted output, including format selection and enrichment/history controls, and provides a Report History workflow for reviewing and comparing saved assessments. The Tool Catalog can prepare Nmap `quick_tcp`, `top_tcp`, `syn_tcp`, `full_tcp`, `os_detection`, `nse`, `top_udp`, `common_udp`, and `tcp_udp` tasks through the same persisted Scope audit flow as Task Manager, with IP, CIDR, and DNS hostname targets; CIDR containment is evaluated and recorded as advisory Scope metadata, and hostname lookups are pinned to resolved IP addresses and retained as Task artifacts. The form also provides validated port/range selection, timing templates (T0–T5), configurable retry count, ARP discovery, host timeouts, probe delays, packet-rate caps, source ports, and argv-only additional Nmap options; named per-tool presets can be saved, listed, activated, and deleted from both CLI and TUI; it also prepares passive Subfinder domain-enumeration tasks, low-impact HTTPX origin probes, and single-domain dnsx DNS inventory tasks through the same persisted Scope audit flow. Operator start/approval follows the selected operating mode, and catalog-only integrations are not shown as executable. The Textual Task Manager can run one Worker cycle for the active Engagement, then refresh task status, results, events, and artifacts without starting a background daemon. It now also presents exact PostgreSQL queue/lease health, reconstructs per-dispatch attempt history with attempt-scoped artifact provenance, and requires an audited operator acknowledgement and reason before retrying failed or blocked work. The same attempt and queue projections are exposed through CLI and API. It can also export selected Task artifacts after validating Engagement ownership, byte count, and SHA-256. New Core capabilities are developed with matching CLI and interactive TUI workflows in parallel. The TUI now also has a dedicated Assessment Stages navigator with all twelve lifecycle areas, arbitrary entry, stage-specific maturity notes, and links to the existing workspaces/Core operations. It does not imply that all twelve workflows are implemented: PoC source is operator-editable in the TUI, configured CLI editor and API; each save creates a new revision while preserving prior snapshots and attempt bindings. Non-executing static validation, seven HTTP diagnostic templates, per-CWE/per-CVE Finding generation, GitHub source review/import, and an editable request-based exploit harness are available. The exploit harness supports operator-selected HTTP methods, headers, credentials, inline/file-backed bodies, redirects, response assertions and optional timeouts; it is not restricted to GET-only or read-only requests. Broader vulnerability-specific exploit logic, multi-forge discovery, target applicability ranking, dependency/runtime validation, sandboxed execution, session management, persistence, lateral movement and cleanup remain product gaps.


The planned lifecycle documentation, its current coverage, and outstanding specification work are tracked in the [lifecycle documentation plan](docs/documentation-workstream.md).

The Core Planner also provides a read-only campaign refresh in both interfaces:
`aptt operations refresh --engagement-id <ID>` re-evaluates every registered
operation against resolver-verified evidence and reviewed Task artifacts.
Use `--inputs-by-operation-json` to bind context such as target, session, or
finding references independently per operation, and `--evidence-sources-json`
to include persisted source records. The TUI exposes the same refresh from Core
Planner. Refreshing is advisory: it does not persist plans, create Tasks, or
dispatch tools; Scope decisions remain advisory audit metadata while operating-mode task flow remains in effect. Accepting a Task artifact with
`aptt operations review-artifact --decision accepted` also triggers this
read-only refresh automatically; rejected artifacts do not. The CLI and TUI
therefore refresh the campaign preview after operator-approved evidence review.

## Project Readiness (last weighted snapshot)

<sub>Weighted estimate: **56%** (2026-12-29) · branch: `main` · source audit: [2026-12-29](docs/current-state-audit.md)</sub>

**Weighted readiness estimate:** `███████████░░░░░░░░░` **56%**

This is a weighted estimate of APTT's readiness as a complete product, not the volume of code written. A stage is considered complete only when its implementation works, is integrated with the shared Core, has meaningful positive and negative tests, is documented, and has CI evidence. A tool directory, placeholder interface, or roadmap description does not count as implemented functionality. The overall score is the weighted sum of the stages; weights represent their contribution to the complete product. Percentages are rounded and reassessed only when verified implementation scope changes. The 2026-12-22 reweighting includes Worker-result and reviewed-artifact feedback refresh, latest-snapshot semantics per Task attempt, CLI follow-up candidate projection, a shared source-reference resolver across CLI/API/TUI, immutable source Task/plan lineage, plan-level Task deduplication, PostgreSQL handoff history with legacy backfill, and saved-plan provenance in TUI/API. The 2026-12-23 reassessment additionally counts cross-domain evidence-intake/review planning for seven asset domains, its Campaign Discovery and CLI/TUI integration, CWE follow-up routing to domain-specific operations, independent TCP/UDP coverage-gap recommendations, and the persistent Discovery refresh/history/diff lifecycle. Discovery snapshots are immutable, engagement-scoped, SHA-256 verified, revisioned and deduplicated when unchanged; Worker completion refreshes them, and API/CLI/TUI expose the saved state. Structural diffs compare assets, coverage and planning candidates without treating changes as vulnerability confirmation or execution authorization. These remain manual evidence workflows and guidance, not new executable adapters. Policy-aware automatic recommendation queueing, complete iterative collection/normalization, and standalone-work linking remain open. The 2026-12-25 reassessment adds three independently weighted capabilities: Finding-linked PoC attempt lifecycle with immutable Task/Evidence lineage (+9 PoC Engine stage points), guarded operator-only Task transitions and cancellation (+9 Task Manager stage points), and PoC event visibility in the Engagement Activity timeline across API/CLI/TUI (+9 Projects/Engagements stage points). The 2026-12-26 PoC milestone adds three further independently verified slices: operator-editable PoC revisions across CLI Shell/CLI/TUI/API, Finding-guided bounded exploit generation with revision-bound static validation, and automatic persisted static validation surfaced to the operator. These add 27 PoC Engine stage points; at the fixed 12% stage weight, the contribution is 3.24 overall points. The 2026-12-29 Worker-backed PoC milestone adds nine PoC Engine stage points for explicit Finding-linked queueing, exact-revision execution, streamed output, bounded memory capture with full-stream hashes, cancellation and lease recovery, plus four Task Manager stage points for the new PoC Worker adapter and its persisted lifecycle. The combined contribution is 1.56 overall points; the recalculated weighted score is 55.96%, displayed as 56%.

| Major stage | Readiness | What works and what remains |
|---|---:|---|
| **1. Standalone foundation and architecture (weight: 8%)** | `██████░░░░` **60%** | An installable CLI, PostgreSQL, migrations, API, Worker, and basic packaging are available. Remaining work includes the internal namespace migration, operational resilience, comprehensive failure recovery, and release validation across all supported platforms. |
| **2. Reconnaissance and vulnerability intelligence (8%)** | `███████░░░` **73%** | NVD CVE/CPE/keyword research, CISA KEV, OSV PURL/version advisory lookup, and Red Hat CSAF VEX for supported RPM package/product-stream identities are implemented or partially integrated. GitHub repository search, Exploit-DB metadata and NVD Exploit-tagged references provide public PoC leads only. CWE hypotheses are persisted independently from CVEs, with source-report provenance, component context, domain, affected-asset references, prerequisites, alternative explanations, missing evidence and separate lifecycle status; selected deterministic indicators span web/API, network/TLS, network appliances, identity/AD, Windows, mobile, wireless, cloud, Kubernetes, source-code and firmware. Planner consumes asset-scoped CWE correlations and exposes domain operation candidates without creating Tasks or confirming hypotheses. Linux and Windows no-CVE inventory follow-ups already exist and are regression-tested. Remaining breadth limitations include vendor advisory coverage beyond Red Hat RPM VEX and ambiguous/unsupported product identities; public PoC source retrieval/review belongs to the shared PoC Engine. Broader CWE domain rules and diagnostic validation remain open. The 73% figure remains the historical weighted estimate from 2026-12-17 and has not been reweighted by this source audit. |
| **3. Normalization, correlation, and evidence foundation (10%)** | `██████░░░░` **60%** | Normalized models, conservative NVD CPE configuration evaluation, PURL canonicalization, OSV affected-version assessment, Red Hat RPM VEX applicability, canonical Findings, provenance, SBOM graph and exact SBOM-to-OCI/Docker runtime attribution are available. Nmap, DNSx, HTTPX and Nuclei observations correlate through shared Engagement assets; source/version conflicts and unresolved applicability remain visible. Universal cross-domain correlation, broader vendor applicability, complete Attack Graph coverage and evidence-backed attack-path validation remain incomplete. The 60% figure remains the historical weighted estimate from 2026-12-17 and has not been reweighted by this source audit. |
| **4. Projects, Engagements, and assessment workspace (12%)** | `█████░░░░░` **49%** | Projects and Engagements, assets and observations, findings, recommendations, timelines, and parts of Scope and task/evidence views are implemented. Campaign Discovery has immutable PostgreSQL snapshot history and revision comparison across API, CLI and TUI. Engagement Activity now includes PoC start/result events with exact attempt, revision, validation, source hash and linked Task lineage. Full entity isolation and management, persistent custom route lifecycle, and end-to-end workflows remain. |
| **5. Scanner and domain coverage (10%)** | `████░░░░░░` **42%** | Multiple network, web/API, source-code, and container scanner formats can be imported; the catalog describes more than 60 tools. The executable Worker runs five bounded scanner integrations: Nmap discovery, passive Subfinder enumeration, low-impact HTTPX origin discovery, single-domain DNS inventory through dnsx, and Nuclei vulnerability scanning with advisory Scope audit records and JSONL normalization and canonical Finding/Research Report persistence. It also runs explicitly acknowledged, Finding-linked PoC execution Tasks through the `poc_operator` adapter. Nikto, ZAP, sqlmap, WhatWeb, and most other catalog entries remain import/guidance-only rather than executable Worker integrations. |
| **6. Task Manager, execution, and integrations (12%)** | `███████░░░` **72%** | Five bounded scanner integrations plus the `poc_operator` adapter use PostgreSQL Task attempts, leases, event history and immutable artifacts. Finding-linked PoC Tasks pin the exact revision digest, stream bounded stdout/stderr, retain process metadata and attempt-bound Evidence, and reconcile cancellation or lease loss with the PoC Attempt. Worker recovery does not blindly replay a process whose outcome is uncertain. Dependency-aware scheduling, bounded retry/backoff, distributed Worker capacity/health, robust recovery after abrupt host loss, terminals/sessions, and uniform lifecycle contracts for future adapters remain open. |
| **7. Deterministic Core, Discovery, and Planner (20%)** | `██████░░░░` **61%** | A capability registry with catalog-declared asset-binding contracts, forward evidence transitions with explicit missing-input/evidence details, evidence-gap follow-up, Core operation plans, Worker task dispatch, and parts of Kubernetes/SBOM planning are available. Discovery, Classification, and Attack Surface Mapper foundations exist as separate Core modules with tests, alongside Planner and Worker-feedback slices. Worker success and reviewed-artifact revisions refresh Discovery; immutable SHA-256-verified PostgreSQL snapshots have monotonic Engagement-local revisions, no-change deduplication, bounded metadata history, and structural revision diffs. The latest successful snapshot is authoritative per Task attempt. Follow-up candidates are surfaced in CLI, and one shared resolver now validates their source Task, attempt, candidate, and immutable source-plan digest consistently across CLI, API, and TUI. TUI carries provenance from Discovery into saved plans; API accepts the same source reference; stale or mismatched candidates are rejected before plan persistence. Durable plan-to-Task handoffs preserve lineage, deduplicate by immutable plan, and expose live PostgreSQL history with legacy Task backfill. Core now declares 14 additional evidence-intake/review operations across mobile, wireless, endpoint, cloud, database, IoT/firmware, and network-appliance domains. Their inputs, evidence providers, backward branches, profile compatibility, and manual-only execution status are integrated into Campaign Discovery, CLI, and TUI; CWE follow-up now selects these domain operations from matching hypotheses. Policy-aware automatic recommendation queueing, automatic collection/normalization, the complete iterative collect → normalize → classify → identify gaps → plan → collect loop, persistent custom route lifecycle, standalone-work linking, and cross-domain parallel branches remain. |
| **8. PoC Engine and exploit engineering (12%)** | `███████░░░` **70%** | PoC identity, editable SHA-256 revision history, static validation, independent CVE/CWE context, Finding-guided diagnostic/exploit generation and reviewed public-source import are integrated. CLI Shell, regular CLI, TUI and API support operator-local execution; CLI Shell, TUI and API also support explicitly acknowledged Worker-queued execution for Finding-linked PoCs. The Worker pins and verifies the exact source digest, streams output, records bounded process results and attempt-bound Evidence, and reconciles cancellation/lease loss. Standalone PoCs remain usable without fabricated Engagement, Task or Evidence records; they run locally rather than entering the Finding-linked Worker queue. Output capture is bounded per stream while full-stream SHA-256 and byte counts remain available. Full target compatibility ranking, broader vulnerability-specific exploit coverage, multi-forge source discovery, dependency/runtime validation, repair, CVSS and sandboxed execution remain open. |
| **9. Complete post-access lifecycle (5%)** | `░░░░░░░░░░` **0%** | Access Context, sessions/shells, privilege escalation, internal reconnaissance, persistence assessment, post-exploitation, lateral movement, cleanup/recovery, and their unified audit/evidence lifecycle have not yet been implemented as a complete capability. |
| **10. GUI and optional LLM layer (3%)** | `░░░░░░░░░░` **0%** | An early PySide6 shell exists, but the target Tauri 2 + React + TypeScript GUI and full LLM integration are not ready. GUI development follows Core completion; the LLM remains an optional final client layer. |

**How to read this estimate:** stage percentages represent readiness against the stage's target acceptance criteria, not the percentage of code or tests completed. Stage weights are shown in parentheses and add up to 100%. The overall percentage is recalculated using these weights. The 2026-12-25 snapshot includes the 2026-12-23 immutable Discovery history and structural diffs plus the PoC operator Task lifecycle, guarded Task reconciliation, and Engagement Activity integration. Detailed criteria and open tasks are tracked in the [roadmap](docs/roadmap.md); the latest source-level status and operator UX gaps are recorded in the [current-state audit](docs/current-state-audit.md); the [implementation audit](docs/implementation-audit.md) remains the chronological implementation log. The percentages are updated when a substantial set of criteria is completed or reassessed, not after every commit.

---

## Current interfaces

### 1. CLI (interactive workspace foundation and command interface available)

The current CLI provides explicit commands for analysis, workspaces, Scope, Core planning, persistent Discovery refresh/history/diff, tasks, tools, and reports. Bare `aptt` now asks the operator to choose the Textual Operator Workspace (TUI) or the persistent interactive CLI Shell; non-TTY invocation prints help without blocking. Use `aptt tui` or `aptt shell` to enter an interface directly. The CLI Shell reuses the regular argparse command tree and dispatcher, so new CLI commands are automatically available there with cream-white input, separately colored workspace context, command completion, persistent history, and validation after Enter, and `help`, `clear`, `exit`, and `update` built-ins. The `update` built-in invokes the host-side `scripts/update.sh` updater and returns to the Shell when the update completes. Tool configuration is discoverable through `aptt tools options <tool>`; `aptt tools configure <tool>` opens the shared schema-driven editor and saves a per-user profile, while `aptt tools configure <tool> --options-json '{...}'` supports scripted profile updates. `aptt tools preview <tool> --target ...` validates the saved profile and prints the adapter-generated argv without executing the tool. Nmap, Subfinder, HTTPX, dnsx and Nuclei expose schema-backed native options; CLI Shell, TUI, operation preview and Worker command construction share the same per-user profile and adapter builder. The `update` built-in returns control to the host launcher, which runs the same `scripts/update.sh` workflow and then reopens the shell. The full animated project banner is reserved for `aptt info` and CLI Shell startup; TUI startup has its own compact Operator Workspace banner, while `-h`/`--help` never animate. The workspace supports Project and Engagement selection/creation, independent campaign setup choices, and a searchable tool catalog with integration, execution-adapter, platform, action, format, and limitation details. The explicit command interface remains available for scripts and CI. The Assessment Stages menu is available from the sidebar, Dashboard, or `G` shortcut. It lists all twelve lifecycle areas, allows independent entry, shows registered Core operations and implementation boundaries, opens the related workspace, and routes supported operations into Core Planner. Stages without implemented operations are visibly marked rather than presented as executable. This is still an early workspace foundation, not the finished operator experience; Planner, Scope, task queue, progress, reports, and persistent context navigation remain open. See the [CLI interaction specification](docs/cli-ux-spec.md) for the intended navigation, context handling, guided workflows, and acceptance gates.

Pass raw scanner output as a file or through stdin. APTT identifies supported formats and parses them itself; you do not need to convert terminal output into JSON.

With the Docker Compose installer, the CLI runs inside a container. Copy host files into the mounted input directory and pass their container path. Generated files written under /app/data persist in the installation's data directory.

~~~powershell
# Copy a host-side Nmap text export into APTT's mounted input directory
Copy-Item .\scan.txt "$env:LOCALAPPDATA\APTT\app\input\scan.txt"
aptt analyze /input/scan.txt

# Parse Nmap XML and save the JSON report on the host
Copy-Item .\scan.xml "$env:LOCALAPPDATA\APTT\app\input\scan.xml"
aptt analyze /input/scan.xml --format nmap_xml --output /app/data/report.json

# Pipe terminal output into APTT and print JSON
nmap -sV -oN - 192.0.2.10 | aptt analyze --json

# Paste multiline scanner output manually, then enter .end on a separate line
aptt analyze --paste
~~~

The Compose installer already starts the local API and background Worker. The API is available at http://127.0.0.1:8765; do not start a second server with aptt serve in this deployment. The Worker currently executes bounded Nmap, passive Subfinder, low-impact HTTPX, and single-domain dnsx task paths; most other catalog entries remain non-executable. The optional aptt worker --once command is for deliberately running a separate one-shot Worker; do not run it concurrently with the Compose Worker unless you intend to run multiple workers.

Create and organize persistent workspaces before analyzing a campaign:

```powershell
# Create a project for one product, organization, or environment
aptt projects create --name "Example environment"

# Create a separate engagement under the returned project ID
aptt engagements create --project-id <PROJECT_ID> --name "External assessment" --profile black_box --mode assisted `
  --stealth-strategy-json '{"profile":"low_observability","execution_mode":"controlled_validation","request_rate_per_second":3,"max_concurrency":2,"collection_depth":"minimal","retry_budget":1}' `
  --scope-json '{"include":["example.test"],"exclude":["admin.example.test"]}'

# Inspect the stored project and engagement context
aptt projects show <PROJECT_ID>
aptt engagements show <ENGAGEMENT_ID>

# Attach a report to the active engagement
aptt analyze /input/scan.xml --format nmap_xml --engagement-id <ENGAGEMENT_ID>

# Browse reports for only that engagement
aptt history list --engagement-id <ENGAGEMENT_ID>

# Review one canonical recommendation per evidence gap across the engagement
aptt recommendations list --engagement-id <ENGAGEMENT_ID>

# Close the campaign, then archive the project if desired
aptt engagements set-status <ENGAGEMENT_ID> closed
aptt projects set-status <PROJECT_ID> archived
```

Project and engagement IDs are stable UUIDs. Reports retain their engagement link, and recommendation status is stored separately per engagement. Closing an engagement prevents new reports from being attached while preserving its history. A project can be archived only after its active engagements have been closed or archived.

The `--scope-json` value is descriptive engagement metadata, not the runtime policy. Each Engagement independently stores an operating mode (`manual`, `assisted`, `automated`), a Scope mode (`scoped`, `unscoped`), an execution-impact profile (`passive`, `low_impact`, `active`, `intrusive`), and a campaign-wide Stealth Strategy. The strategy is persisted separately, included in Core operation plans, and snapshotted onto each task so later campaign changes cannot silently rewrite queued work. Campaign setup also stores an independent lifecycle starting phase (from planning through reporting); this does not constrain the operator from selecting any other compatible Core operation. The interactive workspace guides selection of the lifecycle phase and principal Stealth Strategy controls, while explicit CLI creation accepts `--lifecycle-entry-point` and `--stealth-strategy-json`. Its visibility profile and execution mode shape phase-specific planning context; they do not grant permissions or restrict the tool catalog; Scope/action policy results are advisory metadata, not execution gates. The current strategy-aware planner foundation is implemented, while adapter-specific enforcement of its operational parameters remains in development. The default Scope mode is `scoped`; explicitly choose `--scope-mode unscoped` to disable Scope target allowlist matching for that Engagement. Unscoped means Scope does not impose a target allowlist; it does not establish legal authorization. Scope action categories remain part of the recorded technical Scope policy. A versioned Scope Policy workflow records target/action/time rules and immutable decisions for operator visibility and provenance. Task creation and the Nmap execution path persist and revalidate Scope decisions as advisory metadata; an out-of-scope result does not block an operator-selected action. The execution-impact profile is retained as campaign configuration and a task snapshot; it does not act as an action-permission ceiling. The Nmap adapter constructs `quick_tcp` (100 common TCP ports), `top_tcp` (top 1,000 TCP ports), `syn_tcp` (SYN scan of the top 1,000 TCP ports), `full_tcp` (all 65,535 TCP ports), `os_detection` (TCP OS fingerprinting), `nse` (default/safe NSE scripts, with a custom comma-separated selector available in TUI and task input), `top_udp` (top 100 UDP ports), `common_udp` (a curated common UDP port set with lightweight version detection), and `tcp_udp` (combined top-100 TCP and UDP discovery) commands. All profiles accept an optional validated comma-separated port list/range, exposed in TUI; TCP discoveries receive a separate service/version pass for each discovered port. The background Worker claims eligible tasks from PostgreSQL and dispatches all nine discovery profiles plus service/version detection for every discovered TCP port. Hostname targets are resolved before execution and pinned to the resolved IP addresses; CIDR targets are evaluated for full Scope containment and the decision is recorded, without blocking execution. Each discovery profile records a fresh protocol-specific Scope decision immediately before process launch as advisory metadata; the selected impact profile is retained as campaign configuration and does not block active scanning. The Worker image grants `CAP_NET_RAW` only to the Nmap executable so non-root UDP discovery can create raw sockets; the container itself receives no `NET_ADMIN` capability. The Worker renews leases, observes cancellation requests, enriches normalized results, saves an Engagement-linked report and follow-up recommendations, and persists attempt-versioned discovery and service-detection XML/stderr, normalized JSON, and report JSON as immutable SHA-256 artifacts. The Worker retains protocol-specific TCP/UDP fingerprints from combined scans and keeps UDP service evidence separate from TCP service/version enrichment. The Worker currently executes five bounded scanner integrations (Nmap, Subfinder, HTTPX, dnsx and Nuclei) plus the `poc_operator` adapter for explicitly acknowledged Finding-linked PoC Tasks. Other catalog tools remain non-executable. DNS/redirect revalidation, authenticated identities, and recovery-time OS process supervision remain incomplete.

Inspect the current tool capability catalog without launching any external program:

```powershell
aptt tools list
aptt tools list --domain web --action active_scan --json
aptt tools list --platform kali --import-format nmap_xml --json

# Probe availability/version for adapters actually implemented by APTT
aptt tools status
aptt tools status --json
```

The capability catalog distinguishes command guidance from scanner-output import support and does not claim that a tool is installed. `tools status` probes only concrete APTT adapters (Nmap, Subfinder, HTTPX, dnsx, and Nuclei); it does not launch assessment scans. Catalog entries without an executable adapter are never probed or dispatched.

Select the Engagement's operating and impact modes when creating it:

```bash
# Explicitly unscoped by target allowlist; impact profile is a campaign setting
aptt engagements create --project-id <PROJECT_ID> --name "Assessment" \
  --profile gray_box --mode assisted --scope-mode unscoped --impact-profile active

# Create an idempotent quick TCP task; Manual mode waits for operator start
aptt tasks create --engagement-id <ENGAGEMENT_ID> --type network_discovery \
  --target 198.51.100.40 --action active_scanning --tool-id nmap \
  --idempotency-key discovery-001 --created-by operator --third-party unknown \
  --input-json '{"profile":"quick_tcp"}'

# Run passive subdomain enumeration and persist each discovered domain with provenance
aptt tasks create --engagement-id <ENGAGEMENT_ID> --type external_reconnaissance \
  --target example.com --action passive_collection --tool-id subfinder \
  --idempotency-key subfinder-example-001 --created-by operator --third-party no

# Use the bounded top-port profiles when the engagement policy allows active scanning
aptt tasks create --engagement-id <ENGAGEMENT_ID> --type network_discovery \
  --target 198.51.100.40 --action active_scanning --tool-id nmap \
  --idempotency-key discovery-top-tcp-001 --created-by operator --third-party no \
  --input-json '{"profile":"top_tcp"}'
aptt tasks create --engagement-id <ENGAGEMENT_ID> --type network_discovery \
  --target 198.51.100.40 --action active_scanning --tool-id nmap \
  --idempotency-key discovery-top-udp-001 --created-by operator --third-party no \
  --input-json '{"profile":"top_udp"}'

# Inspect, start, and follow the task's append-only lifecycle history
aptt tasks list --engagement-id <ENGAGEMENT_ID>
aptt tasks show <TASK_ID>
aptt tasks transition <TASK_ID> --action operator_start --actor operator
aptt tasks events <TASK_ID>
aptt tasks artifacts <TASK_ID>
aptt tasks artifacts <TASK_ID> --download <ARTIFACT_ID> --output /app/data/artifact.xml
```

Operating modes control how tasks are scheduled and dispatched; they are not a legal authorization confirmation. Worker execution records fresh Scope decisions at dispatch and immediately before process launch as advisory metadata. The Compose deployment starts the Worker automatically. Use `aptt worker --once` only when deliberately running a separate one-shot Worker; avoid running it concurrently with the Compose Worker unless multiple workers are intended. The Worker supports all nine Nmap discovery profiles (`quick_tcp`, `top_tcp`, `syn_tcp`, `full_tcp`, `os_detection`, `nse`, `top_udp`, `common_udp`, and `tcp_udp`) plus Subfinder passive domain enumeration, low-impact HTTPX origin probes, and single-domain dnsx DNS inventory. Subfinder and dnsx JSONL outputs are retained as task artifacts; discovered hostnames and DNS records become unverified engagement-scoped observations with source and tool-version provenance. HTTPX retains normalized origin responses and per-address Scope decisions. Service-version detection records an advisory Scope decision per discovered TCP port and covers every open TCP port returned by discovery; the full TCP profile uses extended execution time and output limits to retain the complete scan report.

Update a saved recommendation state directly from the terminal:

```powershell
aptt recommendations set-status <RECOMMENDATION_ID> executed
```

Supported states are `suggested`, `executed`, `inconclusive`, and `completed`. For an engagement-linked recommendation, add `--engagement-id <ENGAGEMENT_ID>` so its state is changed only in that engagement.

### Engagement asset inventory

Asset identities are deduplicated only inside their parent Project. An asset becomes visible in an Engagement only after it is explicitly observed/linked there; observation details, source references, confidence, and timestamps remain engagement-scoped and append-only. This prevents one Engagement's collection evidence from appearing in another merely because both reference the same hostname or IP. When a report with parsed hosts/services is saved to an Engagement, APTT automatically creates or updates the corresponding host asset and stores the report-linked observation in the same PostgreSQL transaction.

```bash
# Add an asset observation to one engagement
aptt assets add --engagement-id <ENGAGEMENT_ID> \
  --type hostname --value www.example.test \
  --source nmap --source-ref report:12 --confidence high \
  --details-json '{"resolved_addresses":["192.0.2.10"]}'

# List and inspect assets only in that engagement
aptt assets list --engagement-id <ENGAGEMENT_ID>
aptt assets show <ASSET_ID> --engagement-id <ENGAGEMENT_ID>
aptt assets observations <ASSET_ID> --engagement-id <ENGAGEMENT_ID>
```

Supported asset types: `ip_address`, `hostname`, `domain`, `network`, `url`, `application`, `cloud_resource`, and `device`. IP addresses, networks, hostnames, domains, and URLs are normalized before identity matching. Asset observations cannot be added to closed or archived engagements.

### Engagement finding lifecycle

When a report is saved to an Engagement, APTT also aggregates its findings into an engagement-level registry. The original report remains an immutable snapshot; the registry tracks stable finding identity, first/last seen, occurrence count, latest report, and analyst-selected status. Deduplication is conservative and source-aware; APTT does not fuzzy-merge findings from different scanners.

```bash
aptt findings list --engagement-id <ENGAGEMENT_ID>
aptt findings set-status <FINDING_ID> confirmed --engagement-id <ENGAGEMENT_ID> \
  --actor analyst --note "Confirmed during manual review"
aptt findings events <FINDING_ID> --engagement-id <ENGAGEMENT_ID>
```

Finding states: new, confirmed, false_positive, accepted, and fixed. Status is isolated by Engagement and is preserved when the same finding appears in later reports.

### Engagement timeline

The unified timeline combines saved reports, task transitions, Scope decisions, asset observations, and finding lifecycle events. It is isolated to one Engagement and can be retrieved from either interface.

```bash
aptt timeline --engagement-id <ENGAGEMENT_ID> --limit 200
```

### Versioned scope policy foundation

A separate scope policy can be attached to an active engagement. Provide a JSON file containing the policy fields below (timestamps must include a timezone):

```json
{
  "inclusions": [{"kind": "cidr", "value": "192.0.2.0/24"}],
  "exclusions": [{"kind": "ip", "value": "192.0.2.25"}],
  "permitted_actions": ["passive_collection", "low_impact_discovery", "active_scanning"],
  "valid_from": "2026-12-04T09:00:00+05:00",
  "valid_until": "2026-12-04T18:00:00+05:00"
}
```

```powershell
Copy-Item .\\scope.json "$env:LOCALAPPDATA\\APTT\\app\\input\\scope.json"
aptt scope set --engagement-id <ENGAGEMENT_ID> --policy-json /input/scope.json --created-by operator --reason "Initial technical target/action policy"
aptt scope show --engagement-id <ENGAGEMENT_ID>
aptt scope evaluate --engagement-id <ENGAGEMENT_ID> --target 192.0.2.10 --action active_scanning --third-party no
aptt scope history --engagement-id <ENGAGEMENT_ID>
aptt scope decisions --engagement-id <ENGAGEMENT_ID>
```

`--third-party` is retained as request metadata for audit/context; it is not a legal authorization check and does not itself block a Scope decision. Target inclusion/exclusion, action category, and time-window rules determine the technical Scope result. Policy versions and decision records are append-only in PostgreSQL. The `--created-by` value is currently an operator-supplied audit label, not a verified user identity. Manual Scope evaluation records a decision but does not enqueue or launch a scan. Task creation and Worker execution retain Scope decisions for provenance; only technical input validation, adapter availability, task-state integrity, and actual environment failures can prevent execution.

### 2. Native GUI (early development)

The current transitional PySide6 desktop shell uses the HTTP API and never connects directly to PostgreSQL. The target desktop client is Tauri 2 + React + TypeScript; migration is planned and has not yet been implemented. It currently provides project/engagement selectors and API-backed views for assets, findings, recommendations, tasks, reports, timeline, and tool capabilities, with initial create/update actions.

Install the optional GUI extra in a native Python environment from the repository checkout:

```bash
python -m pip install -e ".[gui]"
aptt-gui
```

The GUI connects to `http://127.0.0.1:8765` by default. Configure `APTT_HOST`, `APTT_PORT`, and `APTT_API_TOKEN` to match the local API, or enter the token when prompted. Keep the token out of source control and screenshots. The full workspace, task/artifact workflows, filtering, and platform-specific packaging are still in progress.

### 3. Local HTTP API (currently available; optional LLM client)

A user pastes raw scanner output into Open WebUI. The model calls APTT with the original text, receives structured evidence, and explains the report. The API and CLI share the same parsers and report models.

- Health: `GET http://127.0.0.1:8765/health`
- Tool capabilities: `GET http://127.0.0.1:8765/v1/tools/capabilities` (optional `domain`, `action`, `platform`, and `import_format` filters)
- Projects: `GET/POST http://127.0.0.1:8765/v1/projects`
- Read a project: `GET http://127.0.0.1:8765/v1/projects/{project_id}`
- Create an engagement: `POST http://127.0.0.1:8765/v1/projects/{project_id}/engagements`
- List a project's engagements: `GET http://127.0.0.1:8765/v1/projects/{project_id}/engagements`
- Read an engagement: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}`
- Unified engagement timeline: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/timeline?limit=200`
- Engagement findings: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/findings`
- Update finding status: `PUT http://127.0.0.1:8765/v1/engagements/{engagement_id}/findings/{finding_id}/status`
- Finding lifecycle events: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/findings/{finding_id}/events`
- Aggregated recommendation history: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/recommendations`
- Add/list engagement assets: `POST/GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/assets`
- Read an engagement-linked asset: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/assets/{asset_id}`
- Read append-only asset observations: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/assets/{asset_id}/observations`
- Current scope policy: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/scope`
- Append a scope policy version: `POST http://127.0.0.1:8765/v1/engagements/{engagement_id}/scope`
- Scope policy history: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/scope/history`
- Evaluate and record a scope decision: `POST http://127.0.0.1:8765/v1/engagements/{engagement_id}/scope/evaluate`
- Create/list engagement tasks: `POST/GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/tasks`
- Read task and transition it: `GET http://127.0.0.1:8765/v1/tasks/{task_id}` and `POST http://127.0.0.1:8765/v1/tasks/{task_id}/transition`
- Read append-only task events: `GET http://127.0.0.1:8765/v1/tasks/{task_id}/events`
- List task artifact metadata: `GET http://127.0.0.1:8765/v1/tasks/{task_id}/artifacts`
- Download immutable artifact bytes: `GET http://127.0.0.1:8765/v1/tasks/{task_id}/artifacts/{artifact_id}`
- Scope decision history: `GET http://127.0.0.1:8765/v1/engagements/{engagement_id}/scope/decisions`
- Change engagement status: `PUT http://127.0.0.1:8765/v1/engagements/{engagement_id}/status`
- Change project status: `PUT http://127.0.0.1:8765/v1/projects/{project_id}/status`
- Analysis: `POST http://127.0.0.1:8765/v1/analyze` (optional `engagement_id` in the JSON body)
- Report history: `GET http://127.0.0.1:8765/v1/reports` (optional `engagement_id` query parameter)
- Saved report: `GET http://127.0.0.1:8765/v1/reports/{id}`
- Compare reports: `GET http://127.0.0.1:8765/v1/reports/{before_id}/compare/{after_id}`
- Update a recommendation status: `PUT http://127.0.0.1:8765/v1/recommendations/{recommendation_id}/status` with `{"status":"executed"}` (also accepts `suggested`, `inconclusive`, and `completed`)

The analysis response includes a `recommendations` array generated by APTT Core. Each recommendation contains its evidence gap, target, objective, tool, command, expected evidence, priority, and status. Recommendations are suggestions only; APTT never executes them. Before running a proposed command, independently ensure that you have the legal right to assess the target and review the Engagement's technical Scope and campaign settings. Submit the resulting scanner output in a subsequent analysis request to repeat parsing and correlation. Recommendation status is persisted locally and restored when the same evidence gap appears again in the same engagement; the engagement recommendation view groups repeated stable recommendation IDs and shows first/last seen, occurrence count, and latest report. Legacy reports without an engagement retain their separate global status namespace. For Linux hosts where a completed NVD service lookup (CPE or keyword) returns no candidates, APTT can request package-manager inventory so distribution revisions and backports can be checked; failed, partial, or deferred lookups do not trigger a false no-CVE conclusion.
- The native API binds to loopback by default and does not require a token for a direct local process connection. In the Docker Compose deployment, requests published through the host port reach the API over the Docker bridge and must include `Authorization: Bearer <APTT_API_TOKEN>` from the installation .env file. Compose publishes the host port only on loopback. Do not broaden that binding for remote/LAN access until TLS termination, authenticated user access, and remote-access controls are deployed.
- OpenAPI: `http://127.0.0.1:8765/openapi.json`
- Interactive docs: `http://127.0.0.1:8765/docs`

See [docs/input-modes.md](docs/input-modes.md) for file, stdin, paste and API input examples, [docs/scanner-formats.md](docs/scanner-formats.md) for supported scanner exports, [руководство по CWE Intelligence](docs/cwe-intelligence.ru.md) for structured CWE evidence and its limitations, [docs/open-webui.md](docs/open-webui.md) for chatbot-only API setup, and [docs/worker-operations.md](docs/worker-operations.md) for Worker deployment, task lifecycle, cancellation, and recovery. APTT does not ship or manage prompt Skills.

## PostgreSQL report history

PostgreSQL is the only supported runtime database. SQLite is not used as an application
backend. Set `APTT_DATABASE_URL` to a PostgreSQL connection URL before starting APTT:

```bash
export APTT_DATABASE_URL='postgresql+psycopg://aptt:password@localhost:5432/aptt'
alembic upgrade head
aptt serve  # native/source deployment only; Compose already runs the API
```

On PowerShell:

```powershell
$env:APTT_DATABASE_URL = "postgresql+psycopg://aptt:password@localhost:5432/aptt"
alembic upgrade head
aptt serve  # native/source deployment only; Compose already runs the API
```

Use Docker Compose for a complete local deployment:

```bash
cp .env.example .env
# Set a unique POSTGRES_PASSWORD in .env before starting
docker compose up --build -d
docker compose run --no-deps --rm cli --help
```

Set both `POSTGRES_PASSWORD` and `APTT_API_TOKEN` to unique random values in `.env` before startup. Requests reaching the container API through the Docker bridge must include `Authorization: Bearer <APTT_API_TOKEN>`; the published host port remains bound to `127.0.0.1`. The Compose deployment also starts a separate Worker image with Nmap, Subfinder, ProjectDiscovery HTTPX, dnsx, and Nuclei installed; it consumes eligible queued tasks for the five scanner integrations and Finding-linked PoC executions when the selected runtime is installed in the Worker image. Tasks for tools without an executable adapter remain queued for a future Worker version. Set `APTT_WORKER_ID` uniquely when running multiple worker replicas; tune `APTT_WORKER_CONCURRENCY` conservatively.

Reports, projects, engagements, recommendation history, and status changes are stored
in PostgreSQL. Schema changes are managed only through Alembic migrations; the
application no longer creates or alters tables at runtime. Existing SQLite databases
are not modified or deleted. A dedicated one-time SQLite-to-PostgreSQL importer is available for existing
installations; do not delete the old database file until the importer has completed
and its table counts and application-level history have been verified.

The one-time importer is now available as `aptt-import-sqlite`. After applying the
PostgreSQL migrations, run `aptt-import-sqlite ./data/aptt.db --dry-run` to inspect
source counts, then run `aptt-import-sqlite ./data/aptt.db` to import into an empty
PostgreSQL database. The importer opens SQLite read-only, writes in one transaction,
refuses to merge into non-empty tables, and preserves report IDs. See
[docs/postgresql-migration.md](docs/postgresql-migration.md) for the full procedure.

The native local API permits loopback clients without a token. The Compose API requires
`APTT_API_TOKEN` for non-loopback container-network clients and is published only on
host loopback. TLS and full user/project authorization are not implemented; do not
publish the port on a LAN or the public internet.
## Testing and fuzzing

For a step-by-step functional check of the installed application on Kali Linux—including CLI, parser, API, PostgreSQL persistence, Projects/Engagements, Scope modes, recommendations, and the Nmap Worker—follow the [Kali functional smoke-test runbook](docs/testing-kali.md), which covers the currently supported Nmap, Subfinder, HTTPX, dnsx, and Nuclei Worker execution paths.

Run the ordinary regression suite with `pytest`. Run the initial Hypothesis property suite with `pytest tests/test_fuzz_properties.py`; run the Atheris coverage-guided scan-parser target with `python fuzz/fuzz_scan_input.py fuzz/corpus/scan -runs=1000 -max_len=65536` after installing `.[dev,fuzz]`. Fuzzing is an independent CI gate and is being expanded across parser, API, workflow, and database boundaries. See [docs/fuzzing.md](docs/fuzzing.md) for reproduction, corpus, and contribution rules.

### Evidence resolver status

Engagement-scoped Core evidence resolution currently supports reviewed Task Manager artifacts, Kubernetes assessment analysis, SBOM imports (CycloneDX/SPDX), Network scanner reports, Web/API scanner reports, and Source Code reports (native analyzer and SARIF 2.1.0). Resolved evidence is bound to the owning Engagement and validates its source/artifact integrity and normalized metadata. SBOM evidence includes a non-empty validated normalized component inventory (with package names and matching CycloneDX/SPDX source markers; version/PURL are retained where supplied), not just an inventory count, so dependency review can consume actual package records. These resolvers provide trusted inputs to deterministic planning. RPM SBOM research also retains explicit binary-to-source PURL provenance and performs separate source-package OSV lookups; source advisory applicability is not promoted to binary-package status or vendor-fixed status without vendor product/build evidence. RPM source references with duplicate case-insensitive qualifiers are rejected as ambiguous. The Core also persists exact-digest SBOM-to-Docker-image-to-running-container component attributions as engagement-scoped `runs_component` relationships when all required source artifacts are present; these links establish inventory/runtime association, not process-level package loading or vulnerability exploitability. See [the implementation audit](docs/implementation-audit.md) and [roadmap](docs/roadmap.md) for verified coverage and remaining work.

## Product direction

The planned product includes a GUI and CLI backed by the same Core and database; engagement and scope management; multi-tool orchestration; external and internal reconnaissance; vulnerability and attack-path research; PoC discovery, generation, debugging and repair; initial access and access-context tracking; privilege-escalation, persistence and post-exploitation research; lateral movement and pivot analysis; cleanup/recovery; and reporting. See [docs/roadmap.md](docs/roadmap.md) for the full lifecycle, architecture, acceptance criteria, and implementation order. See [docs/implementation-audit.md](docs/implementation-audit.md) for the current implementation baseline, fixes made during the audit, and confirmed gaps.

## PoC template generation

APTT generates a separate, editable PoC template for every CWE and CVE declared by an Engagement Finding. CWE templates reuse the curated CWE Intelligence catalogue (label, domain, validation guidance and evidence requirements); syntactically valid CWE identifiers without a curated rule still receive their own identifier-specific template profile. CVE templates embed the exact CVE description, severity, CVSS data, affected-state and public PoC references available in the linked research report. CVE and CWE identities remain independent: APTT never invents a relationship between them.

From Stage Hub / CLI Shell, run `poc generate-templates` and select the Finding by its displayed number. For an exploit-oriented editable request harness, run `poc generate-exploit` and select the Finding by number. The direct CLI forms are also available:

```bash
aptt poc generate-templates-from-finding --finding-id <finding-id>
aptt poc generate-exploit-from-finding --finding-id <finding-id>
```

The same workflow is available through the API:

`POST /v1/engagements/{engagement_id}/findings/{finding_id}/pocs/generate-templates`

Exploit-oriented generation is available separately with
`aptt poc generate-exploit-from-finding --engagement-id <engagement-id> --finding-id <finding-id>`.
It creates an editable exploit PoC revision from the Finding's CVE/CWE context.
The generated request harness accepts operator-selected HTTP methods, headers,
authentication, inline or file-backed request bodies, response assertions and an
optional timeout. The source is not executed during generation; the selected
revision can be run from the PoC Workbench or through the execution API.

Each generated source is a normal editable PoC revision with its own template identity, Finding/report provenance, usage guide and validation contract. The embedded reproduction plan includes the curated CWE objective/domain/evidence requirements or the CVE advisory, affected-state, CVSS, KEV and public-reference metadata available from the linked report. Run `python generated_poc.py --show-plan` to inspect the plan without contacting a target; then edit the source, request parameters, assertions and cleanup logic for the actual environment. The selected revision can be executed from the PoC Workbench. A generated template is a starting point for a reproducible test, not a claim that the vulnerability has been confirmed or that an unreviewed public PoC is valid. Generation itself does not contact the target.

## Design principles

- Accept original scan text; do not require the LLM to normalize it first.
- Preserve Nmap host, NSE, TLS certificate, HTTP fingerprint and unknown-service evidence; weak identity hints are searched separately from confirmed product/version fingerprints.
- Keep parsing, source lookups, version matching, confidence decisions, and follow-up command generation in deterministic APTT Core code.
- Preserve provenance: every finding should include source URLs, retrieval time, and evidence.
- Distinguish a CVE record, a public PoC, a validated PoC, and confirmed exploitation in the wild.
- Never infer vulnerability from a banner/version string alone.
- Generate narrowly scoped follow-up reconnaissance commands from explicit evidence gaps; recommendations are never executed by APTT.
- Keep PoC generation and source editing separate from execution; operators can execute the selected revision through the PoC Workbench.
- Keep source connectors replaceable; no paid intelligence provider is required for the initial version.

## Planned data sources

- NVD CVE API 2.0 (implemented for exact CVE IDs and supplied CPEs)
- CISA Known Exploited Vulnerabilities (KEV) catalog (implemented)
- GitHub repository search for public PoC references (implemented, metadata only)
- NVD reference entries tagged Exploit (implemented, unvalidated references)
- Exploit-DB CSV index lookup by CVE (implemented, metadata only; no exploit downloads)
- Bounded NVD keyword search for service product/version fingerprints without CPE (implemented, low-confidence research leads)
- OSV API for exact-version package/ecosystem advisory lookup (implemented; preserves queried PURL, affected package identity, explicit versions, and structured range events)
- Conservative OSV component-version applicability (implemented for exact package identity and supported stable numeric ranges; unsupported syntax remains unknown)
- GitHub Security Advisories (public data where available; planned)

Availability, rate limits, and coverage vary by source. An API key may improve NVD rate limits but is not mandatory for basic use.

## Current status

Early development. The parser layer currently supports Nmap normal/XML/grepable output, Nuclei JSON/JSONL/text, SARIF 2.1.0 (including bounded source-to-sink code-flow provenance), CycloneDX JSON and SPDX 2.2/2.3 component inventories, Nessus XML, OWASP ZAP XML, Trivy JSON, SQLmap text, WhatWeb JSON, Masscan JSON, Nikto text, Burp Suite XML, Greenbone/OpenVAS XML, Grype JSON, and OSV-Scanner JSON through both CLI and API. Additional scanner formats are added as tested adapters; there is no universal format shared by every scanner. NVD CVE/CPE configuration and bounded product/version keyword lookups, CISA KEV enrichment, OSV PURL/version advisory lookup, and Red Hat CSAF VEX correlation for supported RPM package/product-stream identities are implemented or partially integrated. GitHub repository search, Exploit-DB metadata lookup, and NVD Exploit-tagged reference extraction provide public PoC leads only. Keyword results, advisories and PoC links are not host vulnerability confirmation; Windows no-CVE follow-up, broader vendor coverage, explicit CPE collection and PoC-source coverage gaps remain open. The initial guided follow-up planner also proposes Nmap version-detection and protocol-metadata checks for supported open services, plus bounded TCP coverage checks for hosts reported up without parsed services. Recommendations are generated by APTT Core and exposed in CLI/API reports; they are not executed. CWE hypotheses are stored as low-confidence candidates with domain, affected assets, preconditions, alternatives, and evidence provenance; they do not imply diagnostic confirmation. The Worker executes Nmap `quick_tcp`, `top_tcp`, `syn_tcp`, `full_tcp`, `os_detection`, `nse`, `top_udp`, `common_udp`, and `tcp_udp` profiles, passive Subfinder domain collection, and low-impact HTTPX origin probing when the operator starts the Task and required runtime dependencies are available. HTTPX accepts IP-literal and hostname HTTP(S) origins, pins every resolved DNS answer, preserves per-IP observations and advisory Scope decisions, and does not follow redirects or retry. Nmap OS fingerprints and NSE script results are normalized into host metadata and Findings; Subfinder and HTTPX results become unverified asset observations, not vulnerability findings. Remaining catalog entries are not executable integrations yet. APTT never executes PoCs as a side effect of discovery or generation. Execution is an explicit operator action, either locally or through an acknowledged Finding-linked Worker Task.

## Interactive Docker and Kubernetes inventory imports\n\nThe interactive Assets workspace can import Docker container inspect JSON, Docker image inspect JSON, and Kubernetes API/kubectl inventory JSON from a file or pasted input. Imports display the original source SHA-256 and parser warnings before an explicit `IMPORT` confirmation. Kubernetes imports require an operator-supplied cluster ID and provide a separate RBAC privilege review; neither an RBAC signal nor inventory metadata alone proves exploitability. The parsers redact sensitive Docker configuration and preserve normalized artifact provenance through the same Storage APIs used by the explicit CLI.\n\n## SBOM component inventory imports

APTT imports CycloneDX JSON and SPDX 2.2/2.3 JSON as normalized component inventory, separate from vulnerability findings. The importers preserve package identity (PURL/CPE), version, supplier, licenses, hashes, external references, and dependency relationships where supplied. Component inventory is carried by the normalized parse/report models and, for Engagement-linked reports, is promoted into project-scoped `software_component` assets with engagement-scoped append-only observations. Component identity includes ecosystem and version; repeated SBOM imports append provenance history to the same component identity, while a version change creates a distinct component asset. Component observations retain the normalized SBOM record and its linked NVD/OSV research snapshot, including advisory aliases and source references. Components with CPE identifiers can be correlated with NVD CVE candidates, while supported versioned PURLs are queried against OSV.dev for ecosystem advisories. OSV advisories remain distinct from CVE candidates and preserve aliases, affected-range metadata, and source references. Distro-specific `deb`, `apk`, and `rpm` PURLs use distro-aware OSV lookup and applicability paths rather than generic PURL matching. Core resolves supported distro/product ecosystems and the OSV adapter queries by exact package name, ecosystem, and version; Debian/Ubuntu dpkg, Alpine APK, and supported RPM EVR semantics are then evaluated locally. Unsupported or conflicting release/product identities remain `unknown`. RPM vendor backport/build provenance and source-to-binary package applicability mapping are still incomplete. When a validated RPM source PURL is explicitly declared by CycloneDX 1.6+ `source-distribution` or SPDX `GENERATED_FROM`, Core also performs a separate OSV lookup using the source package name, exact source EVR (including the PURL epoch qualifier), and the same supported vendor/release scope. Source advisory records retain `applicability_subject=source_package` and the SPDX source component reference when it can be bound unambiguously; their tri-state applicability is evaluated against the source EVR, not copied onto the binary package. This does not prove that every binary subpackage built from that SRPM contains the vulnerable code, nor does it establish vendor-fixed status. An SBOM component or CPE lookup hit by itself is not a vulnerability finding and does not prove that a CVE affects the deployed asset. Scanner provenance and the original uploaded artifact hash remain attached to the parse result.

## Optional source/configuration context helper (not a SAST engine)

APTT includes a small, optional source/configuration context helper that can inspect supplied Python or supported line-oriented configuration text without importing or executing the assessed application. This is a bounded enrichment/triage utility for selected patterns and Django/DRF context—not a general-purpose SAST engine, not a replacement for Semgrep/CodeQL, and not a requirement for White-box assessments or CWE/CVE Intelligence. For comprehensive code scanning, import results from specialist SAST tools through SARIF 2.1.0 or their supported native formats.

Python example:

```bash
aptt analyze /input/views.py --format source_code --json
```

Configuration example:

```bash
aptt analyze /input/.env --format source_code --json
```

The current deterministic rules include:
- Bounded same-module interprocedural request-input tracing through simple function arguments and return values into selected shell execution, dynamic evaluation, SQL execution, and redirect sinks.
- Django-oriented review indicators for `csrf_exempt` (including `method_decorator` on class-based views), `DEBUG`, `ALLOWED_HOSTS`, and cookie Secure settings.
- Static same-module URL-route context for literal urlpatterns entries using path()/re_path(), function-based views, class-based as_view() references, and inline or same-file variable-backed include([...]) patterns. Route metadata also propagates from class-based views to findings inside their methods. The analyzer also records recognized Django login/permission decorators and LoginRequiredMixin/PermissionRequiredMixin/UserPassesTestMixin as security-context metadata when a finding maps to a route; these are indicators only, not proof of effective authorization or object-level access control.
- Candidate detection for unsafe pickle/YAML deserialization and XML parser usage that requires entity-resolution review.
- Literal credential-like assignments, with secret values redacted from generated finding text.

This helper is intentionally not being developed toward a complete SAST engine. Its data-flow summaries are bounded to simple same-module function calls, positional and keyword arguments, positional-only and keyword-only parameters, returned values, and direct Python import aliases (`import package as alias` and `from package import name as alias`). Alias normalization is applied consistently to source/sink recognition, interprocedural call summaries, and deserialization checks; it does not execute or import assessed code. It does not perform whole-program or cross-module taint analysis, reassignment-based callable alias tracking, wildcard import or package re-export resolution, `*args`/`**kwargs` expansion, symbolic execution, path-sensitive analysis, or framework-wide authorization analysis. URL routing resolution is limited to literal patterns declared in the same source file; imported URLconfs, dynamic route expressions, string-based includes, router-generated DRF routes, and cross-module view resolution are not resolved. For route-mapped DRF APIView/ViewSet classes, recognized permission_classes, authentication_classes, and @action-level overrides are retained as static context; this does not prove runtime enforcement or object-level authorization. Route-mapped Django views also retain lightweight object-access indicators for queryset filter/exclude calls, recognized ORM manager get() calls, Django get_object_or_404()/generic get_object() lookups, and common ownership-filter keyword fields; unrelated dictionary/request get() calls are excluded. These indicators are not an IDOR verdict. Candidate findings remain low-confidence and proposed until validated with independent evidence. A lack of matches does not establish that the source is secure. Third-party SARIF/SAST imports are the primary path for comprehensive source scanning. APTT's scanner-first architecture does not require the helper to grow into a full SAST product.

## Development

Python 3.12 is the minimum supported runtime; the Docker image uses Python 3.15. See `pyproject.toml` for dependencies and commands.

**Repository workflow:** ongoing APTT development is performed directly on `main`. Do not create new feature/development branches or split routine implementation across parallel branches. Existing legacy branches are integration sources only: inspect their changes, bring only missing and verified work into `main`, and do not continue development on them. A change is not considered complete until its relevant CI checks pass.

## Responsible use

You are responsible for independently ensuring that you have the legal right and permission to assess every system you select. This is a legal responsibility notice, not an in-application authorization confirmation: APTT does not ask users to attest to authorization or require a separate authorization approval step. Scope decisions, operating mode, impact profile, and Stealth Strategy are assessment metadata/settings; they do not establish legal permission or block operator-selected actions.


## Offline Knowledge Base

APTT includes a local cybersecurity Knowledge Base with a dedicated GUI sidebar section and CLI access. Search and article viewing work without an LLM, PostgreSQL, or an active API listener:

```bash
aptt kb categories
aptt kb search "CVE KEV"
aptt kb show aptt.core.command-generation
aptt kb sources aptt.tools.nmap.port-scanning
aptt kb validate
```

See the [Knowledge Base guide](docs/knowledge-base.md) for metadata rules, source review, APTT integration boundaries, and current corpus coverage. The taxonomy is broader than the currently populated article set; empty/planned categories are not presented as complete.


DRF source analysis now includes a method/action-specific object-access evidence chain for same-file route parameters, object lookups, serializers, relation writability, and permission declarations. It reports coverage gaps rather than a CWE-639 verdict; cross-module, inherited, dynamic, router-generated and runtime authorization analysis remain unsupported.


CWE-639 coverage is planned across **Whitebox**, **Blackbox**, and **Hybrid** assessments. The current Django/DRF source analyzer is a partial Whitebox evidence collector only; framework-independent Blackbox object-level authorization testing and Hybrid correlation are not implemented yet. See the [roadmap](docs/roadmap.md) and [implementation audit](docs/implementation-audit.md) for acceptance criteria and current gaps. A CWE-639 result must be based on reproducible cross-principal object access/impact evidence, not an HTTP status or identifier substitution alone.



OSV component applicability is evaluated conservatively: package identity retains PURL qualifiers/subpaths, explicit SBOM versions must agree with versioned PURLs, and unsupported/vendor-specific version semantics remain unknown rather than being inferred.



Debian and Ubuntu SBOM packages with explicit distro-qualified PURLs can be enriched through OSV ecosystem queries and dpkg-compatible version-range evaluation. Alpine APK packages are now supported only when an explicit Alpine release branch can be bound from the PURL `distro` qualifier or a matching `Alpine:vX.Y` ecosystem; version ranges use APK token ordering, including suffix and `-rN` revision semantics. Missing/conflicting release identity and invalid APK versions remain unknown. RPM PURLs now use conservative RPM EVR ordering (epoch, version, release, rpmvercmp segments, tilde and caret). Release binding is supported for explicit distro-qualified AlmaLinux, Azure Linux, Mageia, openEuler and Rocky Linux PURLs; Red Hat requires a matching product-stream CPE ecosystem, while SUSE/openSUSE require explicit product ecosystem metadata. Missing, unsupported or conflicting release identity remains unknown. This is not yet complete vendor backport or source-to-binary package mapping; those still require vendor advisory/build provenance. See the [RPM version specification](https://rpm.org/docs/6.0.x/man/rpm-version.7), [RPM version API](https://rpm.org/docs/latest/api/group__rpmver.html), [RPM PURL definition](https://github.com/package-url/purl-spec/blob/main/docs/types/definitions/rpm-definition.md), and [OSV ecosystem schema](https://github.com/ossf/osv-schema/blob/main/docs/schema.md). See the [APK version specification](https://github.com/alpinelinux/apk-tools/blob/master/doc/apk-package.5.scd), [apk-tools comparator](https://github.com/alpinelinux/apk-tools/blob/master/src/version.c), and [OSV ecosystem schema](https://github.com/ossf/osv-schema/blob/main/docs/schema.md).



Engagement asset graphs preserve explicit SBOM document-to-component membership independently of image digest declarations. This records inventory provenance; runtime attribution additionally requires an exact OCI manifest digest joined to Docker image configuration and a running-container image ID.


The Core provides deterministic SBOM-to-running-Docker-container attribution using an SBOM-declared immutable manifest digest, Docker image RepoDigests/config ID, and a matching running container image config ID; mutable tags and requested image references are never identity evidence. The engagement storage layer verifies original SBOM bytes, normalized SBOM report/document hashes, and content-addressed normalized Docker inventory artifacts against engagement-scoped import records before persisting idempotent `runs_component` relationships. Recalculation runs when an SBOM, Docker image inventory, or Docker container inventory is imported, so evidence arrival order does not matter. Each relationship retains the SBOM report/import references, source and normalized artifact hashes, component identity, manifest/config/container digests, and explicit evidence chain. These links do not prove process-level package loading or vulnerability exploitability; legacy SBOM records without integrity-backed normalized metadata are not used for attribution.


Assessment profiles are independent of Operating Mode, Scope Mode, Execution-Impact Profile, and Stealth Strategy. The campaign setup supports `black_box`, `gray_box`, `white_box`, and `hybrid`. Hybrid combines externally observable Black-box evidence with available internal/privileged White-box evidence while retaining source provenance, confidence, and contradictions. Existing persisted `mixed` values are read as `hybrid`.
