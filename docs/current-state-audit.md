# APTT current-state audit

**Audit date:** 2026-12-19  
**Repository:** `pohib/us3fult00l`  
**Branch:** `main`  
**Source audit base:** `891736b5e8724d03e6e18b69639f2450b2c66aac`  
**CI:** run [50522957101](https://github.com/pohib/us3fult00l/actions/runs/50522957101) is the verification run for this source base; its final result must be read from GitHub Actions. The preceding run [50522113746](https://github.com/pohib/us3fult00l/actions/runs/50522113746) passed 1619 tests but exposed one TUI Pilot OutOfBounds failure when clicking a non-visible stage button. The test now exercises the same stage-opening action through keyboard focus and Enter. Earlier stale label and row-focus assertions were also corrected.

The roadmap remains authoritative for milestone scope, acceptance criteria and delivery order. This document reports implementation evidence and must not redefine milestone gates.

## Repository and runtime

- Runtime persistence uses PostgreSQL; Alembic manages schema migrations.
- Shared Core/application services are consumed by CLI, Textual TUI, API and Worker paths.
- The Core operation registry contains **23 operations across eleven lifecycle stages**. Engagement Setup is a workspace/setup stage and has no Core operation entry.
- Five Worker-backed integrations are implemented: Nmap, Subfinder, HTTPX, dnsx and Nuclei. Other catalog entries are not executable merely because they are listed.
- All twelve lifecycle stages can be entered independently through the CLI Shell and TUI Stage Hub. Independent entry is not equivalent to complete stage execution.

## Lifecycle maturity

| Lifecycle stage | Registered operations | Current maturity |
|---|---:|---|
| Engagement Setup | 0 | Partial — Project/Engagement workspace, Scope and assessment settings exist. |
| External Reconnaissance | 5 | Partial — Nmap, Subfinder, HTTPX and dnsx execution plus SBOM/scanner import and analysis. |
| Vulnerability Research | 4 | Partial — NVD CVE/CPE, CISA KEV, OSV package advisories, Red Hat CSAF VEX for supported RPM identities, public exploit-reference metadata, Nuclei, and persistent CWE hypotheses exist; broad applicability, CWE coverage and validation remain open. |
| PoC Engineering | 1 | Partial — PoC identity, immutable revisions and non-executing static validation exist; source review, generation, repair and runtime validation remain open. |
| Initial Access | 1 | Foundations only — readiness review exists; exploit execution and confirmed Access Context/session workflows remain open. |
| Internal Reconnaissance | 6 | Partial — selected Docker/Kubernetes inventory and review exist; general session-bound discovery remains open. |
| Privilege Escalation Research | 1 | Partial — selected Kubernetes RBAC analysis and evidence foundations exist; host-specific verification remains open. |
| Persistence Research | 1 | Foundations only — evidence-based research exists; mechanism execution and restoration remain open. |
| Post-Exploitation Research | 1 | Foundations only — evidence review exists; session-bound actions remain open. |
| Lateral Movement & Pivot Research | 1 | Foundations only — candidate path research exists; validated pivot execution remains open. |
| Cleanup & Recovery | 1 | Foundations only — recovery review exists; cleanup execution and restoration verification remain open. |
| Reporting | 1 | Partial — report persistence, history and comparison exist; lifecycle-wide coverage reporting remains open. |

## CVE Intelligence — current implementation

The following is present in source and regression tests; it must be extended rather than reimplemented:

- NVD exact CVE lookup, CPE configuration-tree evaluation, bounded product/version keyword lookup and CVSS metadata preservation.
- CISA KEV enrichment, NVD exploit-reference metadata, GitHub repository search and Exploit-DB metadata lookup.
- PURL normalization and package research through OSV, including supported distro-specific package identities and affected-version evaluation.
- Red Hat CSAF VEX client/parser and conservative RPM package/product-stream applicability evaluation.
- Separate service/component lookup states for not attempted, completed, partial, failed and deferred; unknown applicability is preserved when identity or version evidence is insufficient.
- Linux and Windows no-CVE follow-up are both implemented in `follow_up.py`: Linux requests distribution/release and exact package revisions; Windows requests edition/build, installed application versions/publishers and hotfix identifiers. Both are regression-tested. These read-only/operator-run inventory recommendations are evidence requests, not host vulnerability conclusions.

**CVE status:** the M7 requirement to preserve and continue the existing CVE definition/workflow is checked in the Roadmap. The implemented baseline includes NVD, CISA KEV, OSV, supported Red Hat CSAF VEX, public PoC metadata, service-level lookup states, and Linux/Windows no-CVE inventory follow-ups. This is not universal vendor coverage: Red Hat is the currently integrated vendor VEX path, GitHub Advisory Database is not queried, and ambiguous/unsupported product identities remain unknown. Further vendor/source expansion should be treated as an explicit scope extension or a dependency of the shared PoC/evidence work, not as a missing greenfield CVE engine.

## CWE Intelligence — current implementation

The following is already present:

- Deterministic CWE mapping and low-confidence, provenance-preserving hypotheses across selected web/API, network, identity/AD, Windows/Linux, mobile, wireless, cloud, container, source-code and firmware indicators.
- Persistent engagement/finding-scoped CWE hypothesis records and append-only lifecycle events in PostgreSQL.
- Report-ingestion materialization for explicit scanner CWE IDs and supported inferred candidates.
- Evidence-backed validation references resolved to immutable Task artifacts, including ownership and integrity checks.
- Structured component context, assessment domain, prerequisites, alternative explanations, missing evidence, confidence and validation guidance.
- CWE follow-up operation candidates in the existing Core Planner; CWE remains distinct from CVE and Finding status.

**Remaining CWE work from the roadmap:** broader evidence-driven domain coverage; more complete Django/DRF object-access analysis and black-box/hybrid CWE-639 workflows; stronger lifecycle states and domain-specific validation; broader source/asset/Evidence correlation; and CVE/CWE PoC lifecycle integration. The current AST and scanner-text rules are bounded enrichment, not a complete SAST or IDOR engine.

## M7 Core foundations

| Component | Existing implementation | Remaining integration |
|---|---|---|
| Discovery | `core/discovery.py`, entry-point candidates | Full source collection and normalized domain inputs |
| Classification | `core/classification.py`, provenance/conflicts/confidence | Coverage states and complete update lifecycle |
| Attack Surface | `core/attack_surface.py`, confirmed and hypothesis relationships | Full Discovery/Planner integration |
| Domain workflows | `core/surface_workflows.py` | Broader prerequisite-aware workflows |
| Planner | `core/planner.py`, prerequisites, evidence gaps, forward/backward candidates and CWE follow-ups | Evidence-driven multi-domain iterative planning and parallel branches |
| Worker feedback | `core/operation_feedback.py`, verified result-to-candidate refresh | Follow-up Task creation, policy-aware queueing, deduplication and resume |
| Task handoff | `core/task_handoff.py`, lineage, source plan/evidence and idempotency | Complete recommendation lifecycle and branch continuation |
| Campaign workflow | Shared Engagement/Stage context | Persistent stage routing, revisit/skip/repeat/resume and standalone linking |

The M7 roadmap section currently has **29 checked and 80 unchecked acceptance items**. This is checklist progress only, not a weighted implementation percentage.

## CLI Shell and TUI status

- `config` edits local workspace preferences (language, theme and output density); `settings` edits assessment settings (profile, operating mode, impact, Scope and Stealth Strategy). They are separate commands.
- Stage navigation uses `stage open <stage_id>` / `stages open <stage_id>`; the obsolete root `use` selector is not part of the current Shell grammar.
- `operations configure [operation_id]` opens the mapped Worker-backed tool profile. Stage operation previews expose inputs, evidence, adapter, effective profile and argv where an executable adapter exists.
- The Shell retains argparse commands, subcommands, flags, help, history and non-interactive dispatch. Dynamic live completion currently covers Task IDs in supported Task action positions; broader identifier completion is still work.
- The Stage Hub exposes all twelve stages, operation selection, stage activity, findings, tools, reports and related workspaces. This is navigation and visibility, not proof that all stages have executable adapters.

See [CLI UX coverage](cli-ux-coverage.md) for the interface inventory and [operator stage navigation](lifecycle/operator-stage-navigation.md) for stage routing.

## Delivery order and qualification

The authoritative strategic order is **M7 → remaining required M0–M6 work in dependency-aware order → standalone product completion, including GUI → optional M8**. The conflicting historical Stage 1 → M7 statement previously present in this file is superseded.

Physical-terminal qualification on supported Windows/Kali terminals and clean-deployment Worker/manual-import qualification remain release-quality tasks. They must be tracked, but they are not a reason to postpone M7 engineering. GUI work remains deferred until the standalone product is complete.

Do not infer completion from a navigation entry, catalog item, knowledge-base article, or candidate recommendation. Update this audit only when source, tests and CI evidence support the stated boundary.