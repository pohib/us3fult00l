# Lifecycle requirements traceability

**Current implementation baseline:** `main` at `463074892ebb021a57b72935b19a25b79d10d3b6`, CI run [52412582579](https://github.com/pohib/us3fult00l/actions/runs/52412582579) (2,032 tests passed; required CI jobs successful). Historical row descriptions below are reconciled against the current audit; update status only when implementation and verification evidence changes.

Status applies to each named capability, not an entire stage. **Implemented and verified** requires relevant source and tests/CI; **partially implemented** means a bounded subset exists; **documented target** means implementation is not established; **unknown** means evidence is insufficient. See [source inventory](source-inventory.md).

| Area | Core records/services | Audited implementation slice | Status | Milestone dependencies |
|---|---|---|---|---|
| 01 Engagement Setup | Project, Engagement, Scope policy, strategy, entry point | Models, storage, operating and Scope services | Partial | M0, M4, M6 |
| 02 External Reconnaissance | Targets, assets, observations, scanner evidence, tasks | Parsers, asset model, network evidence, bounded Nmap | Partial | M1, M2, M5, M6, M7 |
| 03 Vulnerability Research | CVE/CWE, applicability, findings, source evidence | NVD/CPE, CISA KEV, OSV/PURL, supported Red Hat CSAF VEX, Linux/Windows no-CVE inventory follow-ups, persistent CWE hypotheses and source-code indicators | Partial | M1, M2, M3, M4, M7 |
| 04 PoC Engineering | PoC, revision, validation, execution attempt, Task, Evidence | Editable content-addressed revisions; reviewed GitHub source import; diagnostic and Finding-guided CWE/CVE templates; local and Worker-queued execution; exact-digest and Attempt/Task/Evidence lineage | Partial | M2, M3, M4, M6 |
| 05 Initial Access | PoC revision, task, attempt, Access Context | Scope/task foundations; no complete access subsystem | Target | M0, M2, M3, M6 |
| 06 Internal Reconnaissance | Access Context, vantage, internal assets | Selected Docker/Kubernetes/network import and analysis; no general session-bound collector | Partial | M1, M2, M5, M7 |
| 07 Privilege Escalation Research | Identity, privilege evidence, candidate path | Selected Kubernetes RBAC/privilege analysis | Partial | M1, M2, M4, M5, M7 |
| 08 Persistence Research | Mechanism inventory, artifact registry, cleanup | No dedicated persistence subsystem | Target | M0, M2, M5, M6 |
| 09 Post-Exploitation Research | Access Context, task evidence, impact | No general session-aware workflow | Target | M0, M2, M4, M6 |
| 10 Lateral Movement & Pivot Research | Attack graph, route/vantage, transition | Asset relationships/network evidence only | Target | M0, M2, M4, M5, M6 |
| 11 Cleanup & Recovery | Cleanup obligation, artifact registry, restore task | Cancellation/recovery primitives only | Target | M0, M2, M6 |
| 12 Reporting | Report snapshot, evidence links, coverage | Report persistence/history/comparison | Partial | M0, M2, M4, M6 |

## Cross-cutting contracts

| Requirement | Core owner | Invariant | Verification |
|---|---|---|---|
| Engagement isolation | Context, storage, API | Shared asset identity never merges campaign state | Cross-engagement read/write/task tests |
| Arbitrary entry | Operation registry and Planner | No forced Recon-first sequence | Entry tests for supported operations |
| Scope/action enforcement | Scope service and execution boundary | UI cannot bypass; revalidate before dispatch | Direct service/API/Worker denial tests |
| Evidence trust | Resolver and artifact store | Verify owner, hash, source, target, context | Tamper, wrong-owner, stale, mismatch tests |
| CVE/CWE separation | Research, CWE Intelligence, Finding and PoC records | CVE applicability and CWE weakness hypotheses retain independent identity, provenance, confidence and lifecycle; neither is inferred from the other | CVE-only, CWE-only, combined, unknown-applicability and no-CVE follow-up tests |
| State semantics | Domain services | Hypothesis, task, attempt, observation, access, impact differ | Invalid-promotion tests |
| Tool maturity | Capability registry/adapters | Catalog/import/guidance/execute/session differ | Registry and missing-binary tests |
| Planner determinism | Core Planner | LLM not required for eligibility or plan structure | No-provider deterministic tests |
| Cancellation/recovery | Task Manager/Worker | Cancellation is not rollback | Process termination and residual-state tests |
| Reporting completeness | Reporting service | Partial/unknown coverage disclosed | Partial engagement and evidence-link tests |
| Interface parity | Shared Core services | Clients do not duplicate business logic | Equivalent service-level outcomes |

## Milestone mapping

- **M0 — Standalone foundation:** persistent workspace, runtime, task and policy foundations across stages.
- **M1 — Reliable intelligence collection:** source/scanner collection for reconnaissance and vulnerability research.
- **M2 — Evidence-based correlation:** provenance, identity, applicability and evidence relationships.
- **M3 — PoC and exploit intelligence:** public PoC discovery and future PoC Engine, mainly stages 03–05.
- **M4 — Research workspace:** analyst workflows, findings, research and planning.
- **M5 — Scanner and asset coverage:** import/analysis breadth for stages 02, 06, 07 and related areas.
- **M6 — Usability and integrations:** CLI usability, integration contracts, adapters and execution.
- **M7 — Guided follow-up reconnaissance:** bounded deterministic evidence-gap planning, not all-stage completion.
- **M8 — Optional local LLM integration:** optional final client layer; no Core requirement may depend on it.

The [roadmap](../roadmap.md) is authoritative for exact criteria and delivery order. See [milestone reconciliation](milestone-reconciliation.md). Update a row only after inspecting service, persistence contract, tests and CI evidence. A command, enum, catalog entry or screen is not enough to promote status.
