# APTT documentation

This directory contains operator guides, product specifications, architecture notes and source-level audits for APTT. Start with the project [README](../README.md) for installation and a concise product overview.

## Which document should I trust?

| Question | Canonical source |
|---|---|
| What is APTT intended to become? | [Roadmap](roadmap.md) |
| What is implemented now, what is incomplete, and what passed CI? | [Current-state audit](current-state-audit.md) |
| How are the runtime and shared Core structured? | [Architecture](architecture.md) |
| How do I install and update the CLI? | [CLI installation](cli-installation.md) |
| How do CLI Shell and TUI workflows compare with explicit CLI commands? | [CLI UX coverage](cli-ux-coverage.md) |
| What should operator interaction look like? | [CLI UX specification](cli-ux-spec.md) |
| How does the Worker queue and execute Tasks? | [Worker operations](worker-operations.md) |
| How do PoC source, revisions, validation and execution work? | [PoC Engine specification](poc-engine-spec.md) |
| What are the twelve assessment lifecycle areas? | [Lifecycle overview](lifecycle/README.md) |
| What is implemented in each lifecycle area? | [Lifecycle source inventory](lifecycle/source-inventory.md) |
| How do stage requirements map to implementation and milestones? | [Lifecycle traceability](lifecycle/traceability.md) |
| How do I operate PostgreSQL safely? | [PostgreSQL operations](postgresql-operations.md) |
| What scanner formats can be imported? | [Scanner formats](scanner-formats.md) |
| How do I run a Kali smoke test? | [Kali testing guide](testing-kali.md) |
| How does the offline Knowledge Base work? | [Knowledge Base guide](knowledge-base.md) |

## Documentation layers

- **Normative product requirements:** [roadmap](roadmap.md), [CLI UX specification](cli-ux-spec.md), [GUI design specification](gui-design-spec.md) and [lifecycle stage specifications](lifecycle/stage-specifications.md). These describe target behavior and do not claim that every target is implemented.
- **Current implementation evidence:** [current-state audit](current-state-audit.md), [source inventory](lifecycle/source-inventory.md), [traceability](lifecycle/traceability.md), [CLI UX coverage](cli-ux-coverage.md), [architecture](architecture.md), [Worker operations](worker-operations.md) and [PoC Engine](poc-engine-spec.md).
- **Operator runbooks:** [CLI installation](cli-installation.md), [PostgreSQL operations](postgresql-operations.md), [Kali testing](testing-kali.md), [input modes](input-modes.md), [scanner formats](scanner-formats.md), [recon workflow](recon-workflow.md) and [fuzzing](fuzzing.md).
- **Research references:** [CVE/CWE data sources](data-sources.md), [CWE Intelligence](cwe-intelligence.md), [Open WebUI](open-webui.md) and the repository's separate [Knowledge Base](../knowledge-base/README.md).
- **Historical record:** [implementation audit](implementation-audit.md) retains dated engineering notes. It is not the source of current readiness or implementation status.

## GUI delivery boundary

GUI design documentation is retained as a future product specification. GUI implementation, Tauri migration, preview releases and GUI CI packaging are deferred until the standalone APTT product and its Core/CLI/Worker exit gates are complete. The former preview runbook was removed because it described a non-current distribution path. Do not use old dated GUI notes as release instructions.

## Maintenance rules

1. Update the current-state audit when source-backed behavior changes.
2. Update operator guides when commands, flags, paths, prerequisites or failure behavior change.
3. Update lifecycle inventory and traceability when stage capabilities or evidence boundaries change.
4. Keep roadmap requirements separate from implemented status.
5. Keep historical implementation notes, but mark them as historical and link to the current audit.
6. Validate relative Markdown links after moving or deleting files.
7. Keep repository documentation in English; UI localization is maintained separately.
