# Existing implementation audit

Audit date: 2026-12-04  
Audited branch: `main`  
Baseline implementation commit: `d4f9f92a232a9a6ccd720e12e3eead00de9776bb`  
Last fully green implementation CI: `34cd645e51434d0f236e8dc24cbffa3baff03c5b` ([run 47254658488](https://github.com/pohib/us3fult00l/actions/runs/47254658488)) — quality, PostgreSQL migrations, fuzz-smoke, and Python 3.15 container build passed; 192 tests passed, 87% total coverage, one warning.

## Scope and interpretation

This audit checks the code that exists today against the product architecture and acceptance rules in [the roadmap](roadmap.md). It does not treat roadmap-only features as implemented merely because they are described there. The repository is still an early CLI/API foundation; it is not yet the complete GUI-and-CLI penetration-testing platform.

## Current implemented surface

- Python package and installable `aptt` CLI entry point, with the public `aptt` namespace temporarily delegating to the legacy internal `vre` implementation.
- Scanner input detection and parser adapters for the formats documented in [scanner compatibility](scanner-formats.md).
- Normalized host, service, finding, CPE, CVE candidate, source-evidence, and follow-up recommendation models.
- NVD CVE/CPE and keyword research, CISA KEV enrichment, GitHub repository metadata references, and Exploit-DB metadata references.
- Conservative product identity/CPE correlation and report comparison.
- PostgreSQL report history through SQLAlchemy 2.1/Psycopg 3, persisted recommendation states, CLI text/JSON reports, and local FastAPI endpoints.
- Initial persistent Project and Engagement records with stable UUIDs, status, objective, assessment profile, operating mode, and declared scope metadata; CLI and local API can create/list/retrieve workspaces and update project/engagement lifecycle state.
- The Engagement model stores `assessment_profile`, `operating_mode` (`manual`/`assisted`/`automated`), `scope_mode` (`scoped`/`unscoped`), and `execution_impact_profile` (`passive`/`low_impact`/`active`/`intrusive`) as independent settings. The latter two are persisted through Alembic migration 0003 and exposed through engagement creation in CLI/API. Operating-mode orchestration is not implemented end-to-end: no persistent task planner/queue/worker exists. A deterministic Manual/Assisted/Automated dispatch primitive is implemented in `src/vre/core/operating.py` but is not yet wired to persistent tasks. The execution-impact profile is enforced as an independent action ceiling when a persisted Scope decision is created: passive permits passive collection, low-impact adds low-impact discovery, active adds active scanning/authenticated checks/diagnostic validation, and intrusive permits all declared ScopeAction categories. This ceiling never grants authorization; it can only deny an action that Scope otherwise allowed.
- Engagement-linked reports, engagement-filtered report history, and recommendation status persistence isolated by engagement; legacy unassigned reports and their global recommendation status behavior remain available.
- Engagement-level recommendation registry deduplicates stable recommendation IDs across report snapshots, preserving first/last seen, occurrence count, latest report, and current status while keeping original per-report snapshots intact.
- Alembic-managed PostgreSQL schema baseline covering projects, engagements, reports, and recommendation registries; schema creation no longer occurs at application runtime.
- One-time SQLite-to-PostgreSQL import command (`aptt-import-sqlite`) for preserving legacy workspace, report, and recommendation records; SQLite is not a runtime backend.
- Initial deterministic Nmap follow-up recommendations. They are proposals only; the current product does not launch scanners or execute PoCs.
- Declarative tool capability registry with domain/action/platform/import-format filters, explicit integration levels, and a separate `can_execute` check; catalog expanded to 61 tool entries across the major pentest domains. Candidate additions are catalog-only, and no tool is yet marked executable in the registry.
- Scope policy foundation: deterministic target/action/time-window evaluation; PostgreSQL append-only versioned policy snapshots and immutable decision records protected by database triggers; API and CLI operations to create policy versions, evaluate targets, and inspect history. Decision records are recomputed from the current persisted policy while holding an engagement row lock.
- Scope enforcement is now partially implemented: a PostgreSQL-backed execution-time gate requires a persisted allowed preflight decision, checks exact engagement/target/action/port/protocol/third-party attributes, re-evaluates the latest policy under the storage layer's engagement lock, persists the fresh decision, and fails closed. A scope-gated Nmap execution service now composes preflight, the bounded subprocess executor, and XML normalization. This service is not yet wired to Task Manager, CLI, GUI, or API. Queue-time enforcement across all task creation paths, inheritance/per-target overrides, DNS/address/redirect/alias revalidation, URL path-prefix matching, trusted user identity, independent approval workflow, stale queued-task handling, and emergency stop remain open. API/CLI actor labels are caller-supplied audit metadata, not authenticated identities.
- **Scope mode:** Engagement now persists `scoped` (default, backward-compatible) or `unscoped`; migration 0003 also allows nullable `scope_decisions.policy_version` and persists the decision mode. `record_scope_decision` rejects a Scoped engagement without a policy (no fail-open), while explicit Unscoped creates an immutable decision with policy version `null`, validates target syntax/request consistency, and skips only Scope target matching. The execution gate verifies the decision mode still matches the active Engagement before revalidation. Independent action/impact policy enforcement, mode-change audit workflow, and user-facing GUI selection remain incomplete; Unscoped is not legal authorization.
- Initial adapter contract: argv-only command specifications, local executable/version probing, bounded subprocess execution, timeout/cancellation/output limits, and an injected Scope Gate interface. Initial Nmap adapter detects the local binary/version, builds a validated bounded TCP-discovery command, and normalizes XML output with a source SHA-256. `NmapExecutionService` now persists a preflight Scope decision, blocks denied targets, invokes the subprocess executor with the persistent execution-time gate, and normalizes successful output with task-correlated source metadata. It is not yet exposed through Planner, Task Manager, CLI, GUI, or API; raw XML is not yet retained as a first-class artifact. Nmap execution therefore exists as an internal service primitive, not as a complete user-facing workflow.

## Corrections made during this audit

- Kept native API binding loopback-only by default; non-loopback binds require both `APTT_API_TOKEN` and `APTT_ALLOW_NON_LOOPBACK_API=true`, and middleware enforces Bearer authentication for non-loopback clients. Compose publishes the API only on host loopback.
- Changed bare `aptt` invocation to display help; API startup is explicit through `aptt serve`.
- Made terminal recommendation output explicit that commands are proposals only and require manual authorization/scope checks before execution.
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

## Confirmed gaps — do not mark as implemented

These remain roadmap work, not defects that can be solved by changing labels or adding placeholder screens:

1. **Workspace and authorization:** the initial Project → Engagement foundation, immutable versioned Scope policy storage/history, and persisted policy-decision history now exist. A PostgreSQL-backed `PersistentScopeExecutionGate` also verifies an allowed preflight decision and re-evaluates the latest policy immediately before an adapter process can start. This is a reusable enforcement primitive, not yet the complete Scope Manager: there is no end-to-end CLI/API/GUI policy-management workflow, DNS/redirect resolution enforcement, per-target approval model, emergency stop, or universal queue-time enforcement. The older declared-scope metadata remains descriptive and is not an authorization decision.
2. **Tool execution layer:** scanner import/parsing is implemented; the adapter contract, bounded argv-only subprocess executor, Nmap command builder/XML normalizer, and PostgreSQL-backed execution-time Scope gate now exist. The Scope gate is injectable into the executor but is not yet wired to Planner/CLI/API or a persistent Task Manager. Raw artifact retention, task orchestration, managed terminals, background workers, and watched-directory ingestion remain unimplemented.
3. **Full assessment lifecycle:** multi-domain discovery, PoC engineering and validation, initial access, access contexts, internal reconnaissance, privilege escalation, sessions/C2, persistence/post-exploitation research, lateral movement, cleanup/recovery, and lifecycle reporting are not implemented.
4. **Evidence artifacts:** source names and hashes are now recorded, but the original scanner input is not persisted as a retrievable, immutable raw artifact with task/engagement provenance.
5. **Isolation and state ownership:** recommendation statuses are engagement-scoped for engagement-linked reports. Legacy unassigned reports retain the prior global status namespace. Project-wide access control, asset ownership, evidence ownership, and complete cross-entity isolation remain incomplete.
6. **API security:** explicit non-loopback opt-in and shared bearer-token authentication are implemented. Per-user/project authorization, token rotation/revocation, idempotency, TLS termination, and secure remote/LAN deployment are not implemented. Compose remains host-loopback-only.
7. **Packaging and GUI:** the PySide6 desktop GUI, Windows installer, Kali DEB desktop integration, native release artifacts, clean-install/upgrade tests, and Windows/Kali CI matrix are not implemented.
8. **Localization and operations:** complete Russian/English localization, a full migration/upgrade policy beyond the initial Alembic baseline, automated backup/restore and retention, secure credential storage, secrets redaction, tamper-evident audit, and restart-safe background-task recovery are not implemented. A documented backup/restore runbook and a transactional one-time SQLite importer are present; importer tests pass against a synthetic legacy schema, but real historical database files still require operator validation.
9. **Namespace migration:** public package and executable names are APTT, but implementation modules still live under `src/vre`. The compatibility bridge is temporary; the internal migration and its compatibility/removal tests remain open.
10. **Quality gates:** current CI runs Ruff and pytest on Ubuntu/Python 3.12 against PostgreSQL 19.0, validates Alembic upgrade/downgrade/re-upgrade, fuzz-smoke, Docker Compose configuration, and a non-root Python 3.15 image build. It does not yet qualify Windows/Kali artifacts or run the configured strict mypy check.

## Audit completion rule

A roadmap checkbox may be marked complete only when the corresponding Core implementation, client/API behavior where applicable, negative and boundary tests, persistence/recovery behavior, documentation, and required CI evidence exist. A passing parser test does not establish that the broader assessment lifecycle is implemented.
