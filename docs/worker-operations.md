# APTT Background Worker Operations

The Worker executes five bounded scanner integrations through concrete adapters: Nmap discovery/service detection, passive Subfinder domain enumeration, low-impact ProjectDiscovery dnsx DNS inventory, low-impact ProjectDiscovery HTTPX origin probes, and scoped Nuclei vulnerability scans. It also executes explicitly acknowledged Finding-linked PoC Tasks through the `poc_operator` adapter. Other catalog entries remain non-executable until their adapters are implemented.

## Start the Worker

After a Task is handed off, use the Task Manager commands shown by the CLI:
`task start <task>` for manual mode, `task approve <task>` when explicit approval is required,
then `task open <task>`, `task events <task>`, `task results <task>`, and
`task artifacts <task>` to inspect its lifecycle and outputs. Use `task watch` for progress,
`task cancel <task>` to request cancellation. Retrying a failed or blocked Task requires an explicit acknowledgement and operator reason; for the native CLI use `aptt tasks transition <TASK_ID> --action retry --acknowledge-uncertain --retry-reason "..."`.

For the standard Docker Compose deployment, the persistent `worker` service is the queue
consumer; do not start a second native Worker from the CLI container. Check it with
`docker compose ps worker`, follow logs with `docker compose logs -f worker`, and start it
if stopped with `docker compose up -d worker`. A one-shot consumer can be run with
`docker compose run --rm worker aptt worker --once --engagement-id <engagement-id>`.

The native Worker uses the same PostgreSQL database and migrations as the API and CLI. Apply migrations before starting it. In the standard Docker Compose installation, the Worker service is already started by the installer; do not launch a second Worker unless you intentionally want an additional consumer. The native command below is for a direct Python/source deployment or a deliberately separate Worker process:

```bash
alembic upgrade head
aptt worker --worker-id worker-host-a --concurrency 1
```

Useful options:

- `--worker-id`: stable, unique identity for this Worker process. By default APTT combines the OS user, hostname, and PID.
- `--concurrency`: maximum simultaneous tasks, from 1 to 16. Start conservatively.
- `--lease-seconds`: task ownership lease, from 5 to 3600 seconds; default 60.
- `--poll-interval`: queue polling interval in seconds; default 1.
- `--once`: claim and process at most one eligible task, then exit.
- `--engagement-id`: restrict `--once` to one Engagement.

The scanner adapters require Nmap, Subfinder, ProjectDiscovery HTTPX, dnsx, and Nuclei on `PATH`. The standard Compose Worker image installs all five tools for amd64/arm64, with checksum-verified Subfinder and pinned ProjectDiscovery tool versions. The `poc_operator` adapter uses the exact language runtime selected for the PoC; Python is available in the Worker image, while additional runtimes must be installed in the image or native Worker environment before a PoC that needs them is queued. HTTPX is installed as `pd-httpx` to avoid colliding with the Python `httpx` package CLI; the interactive CLI image also includes Subfinder. Native/source deployments must install Nmap, Subfinder, dnsx, and ProjectDiscovery HTTPX as `pd-httpx` separately. When `input.enrich` is omitted or `true` (the default), it runs the existing NVD/CISA KEV/GitHub/Exploit-DB and service-fingerprint research pipeline before saving the report. Set `input.enrich=false` to skip external enrichment while still creating a report from scanner evidence. If an external research source fails, the Worker records a warning and still saves the scan report rather than discarding successfully collected scanner evidence. Compose passes optional `APTT_NVD_API_KEY`, `APTT_GITHUB_TOKEN`, and HTTP client settings from `.env` to API, Worker, and CLI containers. The Compose deployment includes a separate Worker image with Nmap, Subfinder, HTTPX, dnsx, and Nuclei installed:

```bash
docker compose --env-file .env up --build -d postgres api worker
docker compose --env-file .env logs -f worker
```

The Compose Worker has a 70-second shutdown grace period so it can stop claiming tasks and drain bounded Nmap executions (the current subprocess timeout is 60 seconds). Set `APTT_WORKER_ID` explicitly when overriding the default identity or managing replicas manually. Every concurrently running Worker must have a distinct ID.

## Queue behavior

Task creation follows the Engagement operating mode:

- **Manual:** task remains `awaiting_operator` until `operator_start`.
- **Assisted:** task remains `awaiting_approval` until the task's operational dispatch approval is recorded.
- **Automated:** task enters `queued` when queue-time technical Scope/impact checks pass and no task-level operational approval is configured.

These are task scheduling controls, not legal authorization checks or consent attestations. APTT does not ask users to confirm that they have legal permission; that responsibility remains with the operator.

The Worker claims the five scanner tool IDs (`nmap`, `subfinder`, `dnsx`, `httpx`, and `nuclei`) plus the dedicated `poc_operator` Task adapter. PoC queueing requires an explicitly acknowledged execution attempt, a Finding-linked PoC, an active Engagement and a usable Finding host target. The attempt and Task are bound to the exact PoC revision number, SHA-256 digest and validation record. Standalone PoCs remain executable locally and do not receive fabricated Engagement, Task or Evidence records. Tasks for other catalog entries remain queued until an executable adapter is implemented. Supported task inputs are:

**Nmap**

- `action=active_scanning`; `tool_id=nmap`.
- Supported profiles: `quick_tcp` (default), `top_tcp`, `syn_tcp`, `full_tcp`, `os_detection`, `nse`, `top_udp`, `common_udp`, and `tcp_udp`.
- Targets may be one IP address, CIDR network, or DNS hostname. CIDR ranges must be fully contained in Scope. Hostnames are resolved during preflight, and resolved addresses are pinned to the execution request; every address must independently pass Scope checks. Resolution details are retained as a Task artifact.
- Optional task inputs include a validated port/range selection, timing template (T0–T5), retry count, ARP discovery, host timeout, scan delay, packet-rate cap, source port, JSON-array additional argv tokens, and the `enrich` switch. These options are shared with the CLI preview and TUI tool editor; the exact effective argv is constructed by the same adapter used by Worker execution. Additional argv tokens are passed directly (no shell expansion), and cannot add positional targets or replace APTT-managed output arguments. NSE uses the `default,safe` script set unless an explicitly supported task input overrides it.
- UDP profiles have a bounded 300-second process timeout; full TCP has a bounded 3600-second timeout. The Worker does not treat an open port, DNS answer, or version match as a confirmed vulnerability or Attack Graph edge.
- Timeout, cancellation, non-zero exit, and parse failures retain available partial stdout/stderr and attempt-scoped artifacts before the Task is marked failed. Open the Task in CLI Shell or TUI to see diagnostics derived from both the Task error and retained Nmap stderr; recommendations identify likely reachability, DNS, privilege, or option issues without globally increasing timeouts or rewriting the selected profile.

**Subfinder**

- `action=passive_collection`
- `tool_id=subfinder`
- `target` must be a valid DNS domain (not a URL, IP address, or CIDR range)
- The Worker reuses the Task's persisted Scope decision and records a fresh execution-time decision before launching the process. It stores raw JSONL and stderr as immutable Task artifacts, then creates unverified domain observations with source names, root-domain context, Task ID, and tool version. Malformed JSONL is retained before the Task is failed; out-of-root results are discarded by the parser.


**dnsx**

- `action=low_impact_discovery`; `tool_id=dnsx`.
- One explicit DNS domain only; URL, IP, CIDR, wildcard, wordlist, and expansion inputs are rejected.
- Queries A, AAAA, CNAME, MX, NS, TXT, SRV, SOA, and CAA with one worker, one DNS attempt, a short timeout, and a strict rate limit. PTR is intentionally excluded because this task accepts a DNS domain, not an IP address or reverse-lookup range. No subdomain enumeration, brute force, recursion, or AXFR.
- The exact domain receives a fresh Scope decision before launch and is revalidated immediately before process creation. DNS-derived addresses are inventory observations only and are not independently probed or treated as authorized scan targets.
- Raw JSONL, stderr, and normalized JSON are retained as immutable Task artifacts. Domain and A/AAAA IP assets are unverified observations connected by provenance-bound `resolves_to` relationships, directed from the queried domain to each returned address. Invalid or wrong-family A/AAAA values fail parsing instead of being silently discarded. Other record values remain on the domain observation; no vulnerability finding or confirmed Attack Graph edge is created.

**HTTPX**

- `action=low_impact_discovery`
- `tool_id=httpx`
- `target` must be one absolute HTTP(S) origin; paths other than `/`, credentials, query strings, and fragments are rejected. Both IP-literal origins and DNS hostnames are supported.
- For hostname targets, APTT resolves DNS once, records a Scope decision for the hostname and every returned IP using the same protocol/port, and refuses execution if any address is outside Scope. ProjectDiscovery HTTPX receives its documented JSONL `target` + `ip` input over a bounded private stdin pipe, preserving the hostname for Host and TLS SNI while pinning each connection to the authorized IP. The Worker revalidates the hostname and every pinned IP immediately before process creation; HTTPX does not resolve the hostname again.
- The adapter performs one GET probe, disables scheme fallback, redirects, retries, and inherited proxy settings; it uses one worker thread, caps response reads/saves at 1 MiB, and uses a 10-second per-request timeout. Literal-IP targets do not use stdin; hostname mode sends only APTT-generated pinned JSONL records.
- Raw JSONL, stderr, and normalized JSON are retained as immutable Task artifacts. Each distinct responding IP produces its own unverified URL asset observation, preserving per-address HTTP status, title, server, content type, technology labels, Task ID, and tool version. Multiple addresses share the normalized URL asset identity but remain separate append-only observations; repeated records for the same URL/IP pair are collapsed. A valid pinned endpoint IP is also recorded as an unverified IP asset and linked to the URL with a provenance-bound `serves_application` relationship. The Core Planner can expose these related endpoint/application assets during exact CWE asset resolution, but never converts the relationship into an automatic target binding or a confirmed Attack Graph edge. These are inventory observations, not vulnerability findings.
- Hostname targets are resolved once and pinned through HTTPX's JSONL IP-input feature. Every DNS answer is evaluated against the same protocol/port Scope policy and the decision is retained as advisory metadata. Hostname/IP resolution is pinned and revalidated for target-integrity and DNS-rebinding visibility; an out-of-scope result alone does not block the operator-selected action.

**Nuclei**

- `tool_id=nuclei`; execution is available only through the declared scoped vulnerability-scan task contract.
- The Worker uses Nuclei JSONL output and normalizes supported findings into the canonical Finding and Research Report persistence path.
- Nuclei execution remains separate from PoC execution; imported/template findings are evidence requiring analyst review, not proof that exploitation succeeded.

The Worker applies the selected Nmap profile rather than silently reducing every task to a fast TCP connect scan. TCP profiles use their declared connect/SYN, port-range, OS-detection, or safe NSE behavior; UDP and combined profiles use their bounded UDP port sets and timeouts. For every discovered open TCP port, a separate `-sV --version-light` pass is executed. Each port receives an individual Scope decision for audit; decision outcomes do not filter ports or block execution. The execution-time audit persists fresh per-port decisions immediately before process creation. Service detection has no artificial per-task port cap; the valid TCP port range is the protocol's native 1–65535 range.

## Scope and execution boundary

Before dispatch, APTT verifies that the Engagement is active and the task's target/action lineage is intact. Scope and impact decisions are retained as advisory metadata. Immediately before process creation, `PersistentScopeExecutionGate` checks the exact target/action/protocol context and persists a fresh advisory decision; an out-of-scope result does not block the operator-selected action.

Port-specific Scope inclusions are evaluated and retained as advisory decisions; they do not filter Nmap's selected ports or block a task. All discovered open TCP ports are included in service/version detection. Subfinder uses the `passive_collection` action and domain target, without a port context. Explicit Unscoped mode skips target allowlist matching. Scope/action and impact results are advisory, not product permission gates; legal authorization remains the operator's responsibility.

## Run one Worker cycle from the TUI

Open **Tasks** in the Textual workspace and select the active Engagement. **Run Worker once** claims and processes at most one eligible queued Task for that Engagement, then refreshes the queue, status, result, events, and artifact list. The button is disabled while that cycle is running. Each click creates a unique Worker identity; the action does not start a persistent daemon or replace the normal Compose Worker service. It uses the same PostgreSQL queue, lease handling, execution-time Scope audit, adapter allowlist, and artifact persistence as the native Worker. If no supported Task is eligible, the UI reports that no work was claimed.

Use the continuously running Compose Worker for normal unattended queue processing. The TUI action is intended for a deliberate, bounded operator-triggered cycle.

## Export Task artifacts from the TUI

In **Tasks**, select a Task and one of its listed artifacts, enter a destination file path, and choose **Export artifact**. The workspace rechecks that the Task and artifact belong to the currently active Engagement, verifies the retrieved byte count and SHA-256 against immutable artifact metadata, and only then writes the file through a temporary file followed by an atomic replace. An existing file at the chosen destination is replaced. In the standard Compose CLI environment, use a path under `/app/data` so the export persists on the host after the CLI container exits. If the digest, size, Task binding, or Engagement binding does not match, export is refused.

## Observe, cancel, and retrieve results

```bash
aptt tasks list --engagement-id <ENGAGEMENT_ID>
aptt tasks show <TASK_ID>
aptt tasks events <TASK_ID>
aptt tasks artifacts <TASK_ID>
aptt tasks artifacts <TASK_ID> --download <ARTIFACT_ID> --output /app/data/artifact.xml
```

Cancel a running task:

```bash
aptt tasks transition <TASK_ID> --action cancel --actor operator
```

The Worker polls cancellation state, cancels the execution coroutine, and relies on the adapter-specific subprocess executor to terminate its process group/tree. PoC runtime cancellation uses SIGKILL against the POSIX process group and `taskkill.exe /PID <pid> /T /F` on Windows, with direct-parent termination as a fallback. Both synchronous and asynchronous PoC paths are covered by Windows process-tree smoke tests; runtime command parsing preserves Windows executable paths containing spaces and backslashes. On Worker shutdown, active PoC processes are cancelled and bounded partial stdout/stderr is retained where the lease permits. It then acknowledges cancellation in the task state machine. Finalization is serialized with cancellation by locking the task row in PostgreSQL: if cancellation wins the lock before a worker reports completion or failure, the persisted outcome is **cancelled** and the late worker result is discarded. A completion already committed before the cancellation request remains completed. This prevents a late result from overwriting an operator cancellation. For Worker-queued PoCs, cancellation before dispatch atomically finalizes the Attempt and Task; cancellation during execution moves the Task to `cancellation_requested` and lets the Worker stop the process before finalizing the Attempt.

With the Compose CLI launcher, `/app/data` is mounted to the host app data directory; use that path for downloaded files so they persist after the one-off CLI container exits. Artifact metadata is available from `GET /v1/tasks/{task_id}/artifacts`; download raw bytes from `GET /v1/tasks/{task_id}/artifacts/{artifact_id}`. The response includes the SHA-256 digest in `X-Content-SHA256`. Normalized output is passed through the existing deterministic CVE/service research and follow-up planner; the resulting report is saved to the Engagement's report history and recommendations registry, with its originating task ID and attempt recorded in the report. Raw discovery and service-detection XML, stderr (when present), normalized JSON for each pass, and report JSON are stored as immutable task artifacts. Artifact names include the task attempt number, so a manual retry preserves the prior attempt's output rather than replacing it.

## Failure and recovery semantics

- A missing required tool binary (Nmap, Subfinder, HTTPX, dnsx, or Nuclei), unsupported profile, nonzero exit, timeout, output-limit violation, or parse failure marks the task failed. When process output exists, raw bytes are retained before a parse failure is reported.
- A Scope denial immediately before launch is retained as an advisory decision; it does not mark the Task blocked or prevent process creation.
- Worker heartbeats renew leases only while the same Worker owns a non-expired lease.
- Expired leases are marked failed with an uncertain-outcome message. APTT does not automatically replay work whose external side effects may have occurred.
- A graceful shutdown stops new claims and drains active tasks. If a Worker is killed abruptly outside container supervision, an Nmap child process may outlive its parent; expired-lease recovery records uncertainty but does not yet provide cross-platform PID/process-group recovery. Review the target and host before manually retrying.

Worker actor IDs are currently caller-supplied audit labels, not authenticated user identities. Remote API security, authenticated operator identity, distributed priorities/dependencies, and adapters beyond Nmap, Subfinder, dnsx, HTTPX, and Nuclei remain separate implementation work.


## Task retries

Failed and blocked tasks can be retried without a configured maximum, but every retry is an explicit operator decision. The operator must acknowledge that the previous attempt may already have produced external side effects and provide a reason; both are preserved in the immutable Task event history. Retries are rejected for inactive Engagements. The attempt counter remains audit and artifact-lineage metadata, and the next Worker dispatch revalidates current Scope and execution-impact policy before execution. APTT never automatically replays an uncertain expired-lease attempt.


## DNSX inventory semantics

A DNSX task accepts one explicit DNS domain and requests A, AAAA, CNAME, MX, NS, TXT, SRV, SOA, and CAA records with bounded retries, timeout, concurrency, and request rate. PTR remains excluded from the domain-only task contract. The Worker stores the original JSONL response and a normalized JSON artifact for every attempt; stderr is retained separately when present. A malformed response or non-zero process exit fails the task after preserving the available artifacts, and malformed A/AAAA values are rejected rather than silently discarded.

Successful results create unverified domain observations containing the complete supported record sets. A and AAAA values additionally create unverified IP-address observations and directed `resolves_to` relationships from the queried domain to each address. These are inventory observations only: they do not establish reachability, service exposure, vulnerability, or a confirmed Attack Graph path. Scope is evaluated before execution and revalidated by the persistent execution gate immediately before the process is launched.


## DNS inventory semantics

The dnsx Worker stores A/AAAA answers as unverified `resolves_to` relationships and stores CNAME, MX, and NS targets as hostname assets with directed `aliases_to`, `mail_routes_to`, and `uses_nameserver` relationships from the queried domain. MX preference is retained in the hostname observation and relationship evidence. Every edge records the raw DNS record, task, tool version, and `inference=false`; all remain unverified observations. These records do not establish reachability, service availability, vulnerability, or a confirmed Attack Graph path. TXT values remain attached to the domain observation. The parser validates CNAME/NS hostnames, MX exchange hostnames, and MX preference values (0–65535) before persistence while preserving the original record strings for evidence. Malformed hostname records or MX syntax fail parsing; raw and normalized task artifacts are retained for diagnosis, and no partial graph is committed from a failed parse. The Worker does not probe discovered hostname targets as part of DNS inventory.


SRV records are retained verbatim and create unverified `advertises_service` inventory relationships to their target hostnames. The dnsx JSON schema exposes only the SRV target hostname (not priority, weight, or port), so APTT does not fabricate those fields. An SRV target of `.` is retained in the domain observation but creates no target relationship because it denotes an unavailable service. SOA records are retained as normalized JSON objects containing the primary nameserver, responsible mailbox, and timing/serial fields. dnsx exposes CAA values but omits the original flags and property tag from its JSON representation; APTT preserves those returned values and the raw dnsx artifact without reconstructing missing fields. Neither record family creates ownership, certificate-issuance, or attack-path edges. PTR requires a separate IP/reverse-lookup task contract and is not requested by this domain-only adapter. These additional record families remain unverified DNS observations and never establish reachability or exploitability.


## Core Planner feedback after successful Worker completion

When a Worker successfully completes a Task created from a persisted Core operation plan, APTT runs an advisory Planner refresh after the Task result has been committed. The refresh:

- Revalidates the Task's exact plan ID, SHA-256, operation ID, entry point, current attempt, and linked Task-result/artifact integrity.
- Collects successful Core Tasks from the same Engagement and retains each operation's own most recent saved input context; inputs are never copied from one operation into another.
- Resolves Nmap network reports and Nuclei web reports through the existing canonical, engagement- and target-bound Evidence resolvers.
- Includes Task artifacts as trusted Evidence only when the existing append-only semantic review has accepted a category declared by the originating operation. Subfinder, dnsx, and HTTPX observations remain unverified until separately validated or reviewed.
- Deduplicates candidate projections by operation ID and entry point, then appends the refresh result to the completed Task's event history.

The event types are `core_operation_candidates_refreshed` and `core_operation_candidates_refresh_failed`. A refresh failure does not roll back or fail the already-succeeded Worker Task. The latest result is visible from the stage `activity` command; the full payload is available in Task Events in CLI/TUI.

This refresh is advisory: it does not create, queue, approve, or execute a follow-up Task, and it cannot expand Scope. Operator-selected Task handoff continues through the normal Task Manager lifecycle. The broader roadmap item for policy-aware, deduplicated follow-up Task enqueueing remains open.

## Task prerequisites and dependency-aware scheduling

A Task can wait for one or more prerequisite Tasks in the same Engagement. Attach prerequisites before dispatch:

```bash
aptt tasks dependencies <TASK_ID> --depends-on <PREREQUISITE_TASK_ID>
```

Repeat `--depends-on` to attach multiple prerequisites. Inspect the current states with `aptt tasks dependencies <TASK_ID>`. Dependencies are persisted atomically, cannot cross Engagement boundaries, and cycles are rejected. The Worker does not claim a queued Task until every prerequisite has succeeded. If a prerequisite fails, is blocked, or is cancelled, the dependent Task remains unclaimed and the dependency view reports the terminal failure; resolve the prerequisite explicitly before retrying or cancelling dependent work.


## Finding-linked PoC Worker execution

The PoC Workbench offers two distinct execution paths:

- **Run locally:** the selected exact revision executes on the operator host. This supports standalone PoCs and Finding-linked PoCs without requiring a Worker service.
- **Queue in APTT Worker:** the operator explicitly acknowledges the execution risk and supplies a reason. This path is available only for a PoC linked to a Finding in an active Engagement with a usable host target. It creates a `poc_operator` Task and binds the attempt to the exact revision, source digest, validation record and Task ID.

The Worker verifies that the persisted PoC revision digest still matches the acknowledged attempt and Task input before it claims the process slot. It does not silently switch to a newer revision. A second Worker cannot claim the same PoC process slot. The Task lease is renewed while the process runs; cancellation requests and lease loss cancel the async executor. POSIX execution terminates the complete process group; Windows uses `taskkill.exe /PID <pid> /T /F` to terminate the spawned process and its descendants, with direct-parent termination as a fallback if tree termination is unavailable. The Windows CI smoke test exercises both synchronous and asynchronous process-tree cleanup, while the Worker integration test verifies that a persisted Task cancellation stops a real PoC child process. A lost lease is not treated as permission to replay an uncertain process automatically.

Worker PoC stdout/stderr are streamed as append-only Task events. The live event preview is capped at 256 KiB per stream. The runtime drains both pipes but retains at most 4 MiB per stream by default; additional bytes are discarded rather than accumulated in memory. The persisted result records the retained output, full-stream SHA-256, total byte count and truncation flag. Internal callers of the shared runtime may raise the limit up to 256 MiB per stream; normal operator workflows use the 4 MiB default. Task event previews and cancellation artifacts pass through a line-buffered best-effort redactor for bearer credentials, common secret assignments, cookies and PEM private-key blocks; oversized unterminated lines are omitted from the live preview. Callback/storage failures are recorded separately and do not stop pipe draining. On cancellation, bounded partial stdout/stderr are redacted before being retained as Task artifacts when available. Redaction is a defense-in-depth filter, not a guarantee that arbitrary application output contains no secrets. It does not replace a dedicated low-privilege Worker account, filesystem/network isolation, or a future sandbox.

The execution result is classified separately from vulnerability confirmation: exit code zero means the process completed successfully, not that the vulnerability was proven. Finding-linked execution creates attempt-bound `poc_execution` Evidence with the exact source digest and process metadata. Static validation remains advisory and does not gate execution. This is not a sandbox: PoC source runs with the operating-system privileges of the Worker process. Use a dedicated low-privilege Worker environment and install only the runtimes required by the selected PoCs.
