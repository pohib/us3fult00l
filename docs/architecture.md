# Architecture

## Product boundary

Automated Penetration Testing Toolkit (APTT) is a standalone penetration-testing
research and orchestration platform. The deterministic Core and supported operator
interfaces work without an LLM, Open WebUI, remote agent, or always-on HTTP listener.
The current installable runtime is CLI + PostgreSQL + optional local API + background
Worker through Docker Compose. A transitional PySide6 GUI prototype remains in the
source tree, but GUI implementation, migration and packaging are deferred until the
standalone product's Core, CLI/TUI, Worker and recovery exit gates are complete.

## Workspace and assessment flow

1. An operator creates a Project and one or more Engagements. An Engagement
   stores the objective, assessment profile, operating mode, Scope mode, and
   execution-impact profile.
2. Scanner output or supported inventory evidence enters through the CLI or
   local API. File, stdin, and interactive paste modes are supported.
3. Input detection selects a parser adapter. Parsers normalize hosts, services,
   findings, CPE/CVE candidates, evidence, and source provenance.
4. Research adapters enrich evidence from NVD, CISA KEV, GitHub repository
   metadata, and Exploit-DB metadata. Source failures do not discard parsed
   scanner evidence.
5. Correlation evaluates product identity, CPEs, supported version ranges, and
   available package/backport context. Unknown or incomplete evidence remains
   unknown rather than being promoted to a confirmed vulnerability.
6. Reports and recommendations are stored in PostgreSQL and linked to an
   Engagement when one is selected. Recommendation status is aggregated across
   reports per Engagement while report snapshots remain immutable.
7. Deterministic follow-up planning selects candidate tools from the declarative
   capability registry. A catalog entry does not imply that a binary is
   installed or that an executable adapter exists.
8. Persistent tasks move through the Task Manager lifecycle. Queue-time and
   execution-time Scope/impact decisions are recorded independently of legal
   authorization.
9. The asynchronous Compose Worker executes five bounded scanner integrations: Nmap discovery/service detection, passive Subfinder subdomain collection, low-impact HTTPX origin probing, single-domain dnsx DNS inventory, and scoped Nuclei vulnerability scanning. A separate `poc_operator` adapter executes explicitly acknowledged Finding-linked PoC Tasks. Scanner and PoC paths persist Task events/artifacts with provenance; the Nmap path additionally records per-port Scope decisions for service detection.
10. After a successful Core Task completion, `src/vre/core/operation_feedback.py` refreshes advisory operation candidates from exact plan lineage, successful same-Engagement Task contexts, target-bound Nmap/Nuclei report resolvers, and semantically accepted Task artifacts. The snapshot is appended to the Task event history and exposed through stage activity and Task Events. It does not create or execute follow-up Tasks.
11. The CLI and local API expose the same persisted records and Core services.
    The API is optional for direct Core/CLI workflows and is started explicitly
    when needed outside the Compose deployment.

## Main components

- **Core/domain layer:** parsing, normalization, evidence provenance, source
  enrichment, correlation, recommendation planning, project/engagement state,
  Scope/impact evaluation, and report generation.
- **CLI:** installable aptt command for analysis, workspaces, recommendations,
  Scope policies, tasks, Worker operations, history, and tool capability
  discovery.
- **Local API:** versioned FastAPI endpoints for analysis, projects,
  engagements, recommendations, Scope, tasks, and artifacts. Compose publishes
  the API on host loopback and Docker-bridge requests use the configured bearer
  token.
- **PostgreSQL:** only supported runtime database. Alembic owns schema creation
  and updates; SQLite is supported only by the one-time legacy importer.
- **Task Manager and Worker:** PostgreSQL Task/Attempt state, idempotency,
  approvals, cancellation, leases, event streams and immutable artifacts. Five
  scanner adapters (Nmap, Subfinder, HTTPX, dnsx and Nuclei) plus the dedicated
  `poc_operator` adapter are executable. Finding-linked PoC Tasks pin and verify
  the exact source revision, stream redacted output, retain bounded output with
  full-stream hashes/byte counts, and bind Evidence to the exact Attempt.
- **Tool capability registry:** declarative domain/action/platform/import
  metadata and integration maturity. Most catalog entries are catalog-only or
  import/guidance capabilities, not executable integrations.
- **Docker Compose:** PostgreSQL, migration job, API, multi-tool Worker (Nmap,
  Subfinder, HTTPX, dnsx, Nuclei and the PoC operator runtime), and on-demand CLI
  service. The Worker runs as a non-root OS identity; this is not a PoC sandbox. The Linux and Windows launchers suppress routine
  Compose lifecycle output and do not rebuild images or rerun migrations for
  each command.
- **Remaining product work:** broader vulnerability-specific PoC proof logic,
  target applicability ranking, dependency/runtime validation and sandbox isolation;
  broader scanner adapters and multi-domain workflows; robust host-loss recovery,
  terminal/session management, confirmed Access Context and post-access lifecycle;
  then the deferred Tauri 2 + React + TypeScript GUI and native desktop packages.
  Optional LLM provider integrations remain last and non-essential.

## Persistence

PostgreSQL is the only supported runtime database. The Compose deployment uses
the named aptt-postgres-data volume. Persistent Projects, Engagements, reports,
recommendation state, Scope policy versions/decisions, tasks, task events, and
task artifacts are stored through PostgreSQL and Alembic-managed migrations.
SQLite is not a fallback runtime backend; aptt-import-sqlite is a one-time
read-only-source importer for legacy data.

See [PostgreSQL operations](postgresql-operations.md) for backup, restore, and
non-destructive password-mismatch recovery.

## Scope and trust boundaries

- Scope is an optional technical target allowlist boundary. Engagements have
  explicit Scoped and Unscoped modes; Scoped is the backward-compatible
  default. Unscoped skips only Scope target allowlist matching and does not
  disable independent action/impact controls, approvals, or execution limits.
- APTT does not ask users to attest to legal authorization or require a
  separate authorization approval step. Ensuring the legal basis and permission
  to assess selected systems is the operator's responsibility.
- Scanner output, imported files, API payloads, and external source content are
  untrusted input. Parsers enforce input bounds and preserve provenance.
- External intelligence is evidence, not instructions. Source content must
  never be treated as executable commands.
- A matching banner is not proof of vulnerability. CVE applicability requires
  product/version evidence and source correlation; CWE is a distinct weakness
  taxonomy and does not replace CVE.
- Public PoC metadata is not proof that a PoC works. APTT supports operator-editable
  content-addressed revisions, static validation, Finding-guided diagnostic and
  bounded exploit-template generation, reviewed GitHub source import, local execution,
  and explicitly acknowledged Worker-queued execution for Finding-linked PoCs.
  Execution is not sandboxed; target applicability ranking, broad vulnerability-specific
  proof logic and dependency/runtime validation remain incomplete. Generation and
  discovery never execute source automatically.
- The API binds to loopback in the standard deployment. Compose host requests
  may require the bearer token because the container receives them over the
  Docker bridge. Do not expose the API on a LAN or public network until
  authenticated users/roles, TLS, request limits, and remote-access controls
  are complete.
- The Worker launches five explicitly registered scanner adapters (Nmap, Subfinder,
  HTTPX, dnsx, Nuclei) and the dedicated `poc_operator` adapter for acknowledged,
  Finding-linked PoC Tasks. Other tool catalog entries are not executable merely
  because they appear in the catalog or are installed.


## Attack Graph evidence semantics

The Attack Graph distinguishes observed asset relationships from validated attack transitions. Evidence Records and deterministic path-confirmation requirements are defined in [Attack Graph Evidence and Path Confirmation](attack-graph-evidence-model.md). DNS and inventory observations never imply reachability, exploitability, or impact.


The Attack Graph API exposes an engagement-scoped projection of asset nodes, observed/validated/contradicted relationships, and persisted path claims. Path states are always copied from the deterministic evidence evaluator; inventory relationships alone never imply reachability or confirmation.


Engagement reporting is a read-only composition over immutable scan-report snapshots, canonical finding/recommendation state, and the deterministic Attack Graph projection. It preserves evidence IDs and evaluator blockers while keeping observed edges, validated transitions, hypotheses, and confirmed paths distinct; it does not rewrite historical reports or infer exploitability from inventory.
