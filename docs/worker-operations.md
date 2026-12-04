# APTT Background Worker Operations

The first production-shaped Worker is intentionally narrow: it executes only queued Nmap `quick_tcp` tasks. It does not execute other tools from the capability catalog.

## Start the Worker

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

The Worker requires Nmap on `PATH`. When `input.enrich` is omitted or `true` (the default), it runs the existing NVD/CISA KEV/GitHub/Exploit-DB and service-fingerprint research pipeline before saving the report. Set `input.enrich=false` to skip external enrichment while still creating a report from scanner evidence. If an external research source fails, the Worker records a warning and still saves the scan report rather than discarding successfully collected scanner evidence. Compose passes optional `APTT_NVD_API_KEY`, `APTT_GITHUB_TOKEN`, and HTTP client settings from `.env` to API, Worker, and CLI containers. The Compose deployment includes a separate Worker image with Nmap installed:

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

The Worker only claims `tool_id=nmap` tasks. Other queued tasks remain untouched until an executable adapter for their tool is implemented. Currently supported task parameters are:

- `action=active_scanning`
- `tool_id=nmap`
- `input.profile=quick_tcp` (or omitted, which defaults to `quick_tcp`)
- `target` must be one literal IPv4 or IPv6 address. Hostnames and CIDR ranges are blocked for this adapter until DNS resolution and network-range matching are bound to persisted Scope decisions.

The first adapter pass performs a bounded TCP connect scan of the Nmap fast-port set. For discovered open TCP ports, a second pass runs `-sV --version-light` only against ports with individual allowed Scope decisions; the execution-time gate revalidates every included port immediately before process creation and refuses the batch if the Scope policy version changes while those per-port checks are being made. Ports denied by Scope are omitted and recorded as report warnings. Neither pass uses raw SYN packets or NSE scripts. Service detection is capped at 100 distinct ports per task.

## Scope and execution boundary

Before dispatch, APTT rechecks that the Engagement is active, its operating/impact profile has not changed, the task's Scope-decision lineage is intact, and the current Scope/impact policy still permits the task. Immediately before process creation, `PersistentScopeExecutionGate` checks the exact target/action/protocol context again and persists a fresh decision.

A configured Scope policy with port-specific inclusions does not authorize this current all-fast-ports profile; such a task is denied rather than silently scanning ports outside the permitted list. Explicit Unscoped mode skips target allowlist matching only. It does not establish legal authorization or bypass impact/action controls.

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

The Worker polls cancellation state, cancels the execution coroutine, and relies on the subprocess executor to terminate the process group (SIGTERM followed by bounded SIGKILL escalation where supported). It then acknowledges cancellation in the task state machine.

With the Compose CLI launcher, `/app/data` is mounted to the host app data directory; use that path for downloaded files so they persist after the one-off CLI container exits. Artifact metadata is available from `GET /v1/tasks/{task_id}/artifacts`; download raw bytes from `GET /v1/tasks/{task_id}/artifacts/{artifact_id}`. The response includes the SHA-256 digest in `X-Content-SHA256`. Normalized output is passed through the existing deterministic CVE/service research and follow-up planner; the resulting report is saved to the Engagement's report history and recommendations registry, with its originating task ID and attempt recorded in the report. Raw discovery and service-detection XML, stderr (when present), normalized JSON for each pass, and report JSON are stored as immutable task artifacts. Artifact names include the task attempt number, so a manual retry preserves the prior attempt's output rather than replacing it.

## Failure and recovery semantics

- A missing Nmap binary, unsupported profile, nonzero exit, timeout, output-limit violation, or parse failure marks the task failed. When process output exists, raw bytes are retained before a parse failure is reported.
- A Scope denial immediately before launch marks the task blocked; no process is created.
- Worker heartbeats renew leases only while the same Worker owns a non-expired lease.
- Expired leases are marked failed with an uncertain-outcome message. APTT does not automatically replay work whose external side effects may have occurred.
- A graceful shutdown stops new claims and drains active tasks. If a Worker is killed abruptly outside container supervision, an Nmap child process may outlive its parent; expired-lease recovery records uncertainty but does not yet provide cross-platform PID/process-group recovery. Review the target and host before manually retrying.

Worker actor IDs are currently caller-supplied audit labels, not authenticated user identities. Remote API security, authenticated operator identity, distributed priorities/dependencies, and adapters beyond Nmap remain separate implementation work.


## Task retries

Failed tasks can be retried without a configured maximum. The attempt counter is retained as audit and artifact lineage metadata; it does not prevent another retry. Each retry still follows the normal task state machine, current Scope and execution-impact checks, worker lease handling, and cancellation rules. A retry does not bypass policy or turn a blocked/cancelled/succeeded task into an executable task.
