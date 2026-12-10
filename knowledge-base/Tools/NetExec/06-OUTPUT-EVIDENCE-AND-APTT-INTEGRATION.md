---
kb_id: aptt.tools.netexec.output-evidence
title: NetExec output interpretation and APTT evidence workflow
category: Tools/NetExec
tags: [netexec, nxc, output, evidence, provenance, aptt-integration]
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
  - title: Database general usage
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/database-general-usage
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# NetExec output interpretation and APTT evidence workflow

## Preserve the observation

Capture the exact NetExec version, protocol, target, operator context, command profile (with secrets redacted), start/end time, exit status, stdout, stderr, and any generated files. Preserve raw output before normalization. If output is stored in NetExec's local database, record the workspace and protocol database used.

A terminal capture is not sufficient if it omits errors, truncates output, or mixes results from multiple targets. Keep per-target evidence separable. Use restrictive permissions for evidence directories and review all captures for secrets and personal data before attaching them to APTT.

Example of a local evidence directory setup:

```bash
umask 077
mkdir -p ./evidence/netexec
```

This only creates a local directory with restrictive default permissions; it does not run NetExec or change a target.

## Interpret output conservatively

For each output record, distinguish:
- connection failure, timeout, or filtered service;
- protocol response and identified host/domain;
- authentication success or failure;
- enumeration success, partial results, or permission denial;
- tool-reported privilege indicator;
- confirmed administrative operation;
- independently observed remote command execution or interactive access.

A positive authentication marker does not establish authorization to every share, object, protocol, or host. A tool-reported administrator indicator is a hypothesis until corroborated by the actual rights or operation relevant to the finding.

Do not interpret missing output as proof that an object is absent. Check exit status, stderr, target reachability, DNS, time synchronization, authentication context, query permissions, paging, and local tool version.

## Evidence normalization for APTT

An eventual APTT importer should normalize, at minimum:
- tool name and exact version;
- protocol and target endpoint;
- timestamp and collection host;
- redacted identity/authentication context;
- observation type and raw source location;
- result state and confidence;
- source artifact hash;
- parser version and normalization warnings.

Keep the original output immutable. Parser output must link back to exact source bytes and must not silently convert ambiguous output into a confirmed finding.

## Current integration maturity

The current APTT capability registry describes NetExec as a planned integration. There is no confirmed execution adapter, command builder, output parser, or evidence importer. The tool is not installed or launched by APTT merely because it appears in the registry.

Until those components exist:
- APTT may present these articles as operator guidance;
- the deterministic Planner may identify an evidence gap and explain the relevant NetExec procedure;
- APTT must not mark a NetExec command executable or submit it to the Worker;
- manually collected output must be imported only through a separately supported generic evidence path, with its source and provenance retained.

## Future adapter acceptance requirements

A real integration requires version/capability detection, argv-only invocation, exact target binding, per-target Scope/action checks immediately before launch, credential redaction, cancellation/time/output limits, safe artifact handling, parser fixtures for success/failure/partial outputs, fuzz tests for parsers, and regression tests for ambiguous privilege/authentication states.

## Related APTT guidance

- [Core evidence collection protocol](../../00-KB-Core/EVIDENCE-COLLECTION.md)
- [Active Directory security assessment](../../Endpoint-Security/Active-Directory/AD-SECURITY-ASSESSMENT.md)
- [LDAP signing, TLS, and channel binding](../../Identity-Access-Security/LDAP/LDAP-SIGNING-AND-CHANNEL-BINDING.md)
