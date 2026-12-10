---
kb_id: aptt.tools.netexec.index
title: NetExec knowledge base index
category: Tools/NetExec
tags: [netexec, nxc, smb, ldap, active-directory, index]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: NetExec documentation
    publisher: NetExec project
    url: https://www.netexec.wiki/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# NetExec

NetExec (command name `nxc`) is a network and identity assessment framework that supports multiple protocols. This section documents operator workflows and evidence interpretation; it does not imply that APTT can execute NetExec.

## Chapters

- [01 — Installation and configuration](01-INSTALLATION-AND-CONFIGURATION.md)
- [02 — Protocols and target selection](02-PROTOCOLS-AND-TARGETS.md)
- [03 — SMB assessment](03-SMB-ASSESSMENT.md)
- [04 — LDAP and Active Directory](04-LDAP-AND-ACTIVE-DIRECTORY.md)
- [05 — Credential handling and workspaces](05-CREDENTIAL-HANDLING-AND-WORKSPACES.md)
- [06 — Output, evidence, and APTT integration](06-OUTPUT-EVIDENCE-AND-APTT-INTEGRATION.md)
- [07 — Operational impact and troubleshooting](07-IMPACT-AND-TROUBLESHOOTING.md)

## APTT maturity

The current capability registry lists NetExec as a planned/catalogued integration. There is no confirmed APTT NetExec execution adapter or native output importer in this implementation. Commands in these articles are operator guidance only. The deterministic Core must not enqueue them as executable NetExec tasks until an adapter, parser, target binding, and policy checks are implemented and tested.

## Reading order

Start with protocol/target selection, then use the protocol-specific chapter. Review credential and workspace handling before authenticated collection. Record the exact NetExec version and verify options against the installed binary's help because protocol flags and behavior can change between releases.
