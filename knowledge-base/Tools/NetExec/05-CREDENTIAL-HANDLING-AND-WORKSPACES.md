---
kb_id: aptt.tools.netexec.credentials-workspaces
title: NetExec credential handling and workspaces
category: Tools/NetExec
tags: [netexec, nxc, credentials, workspaces, database, secrets]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Using credentials
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/using-credentials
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

# NetExec credential handling and workspaces

## Credential types and context

NetExec documents protocol-dependent authentication using usernames with passwords, hashes, Kerberos-related material, and credential records stored in its local database. Availability and option syntax vary by protocol and version.

For every credential observation, record the identity, domain/local context, authentication mechanism, target, protocol, time, and outcome. Never label a credential as universally valid because it authenticated to one service.

## Avoid leaking secrets

Command-line arguments can be exposed through shell history, process listings, terminal recordings, crash reports, and CI logs. Do not paste real passwords, hashes, tickets, or private keys into commands copied into tickets or APTT notes. Do not store secrets in ordinary evidence files.

Before using a credential reference or database ID, understand where the secret is stored, who can read the NetExec data directory, whether it is protected at rest, and how it is backed up. APTT's own credential references and secure storage are separate from NetExec's database; do not assume APTT protects secrets that are passed to an external process.

If a password must be entered interactively, confirm the local tool supports a safe prompt mode. Do not invent a prompt flag. If the installed version only accepts a command-line value or file input, treat that as a secret-exposure risk and apply an approved host-level mitigation before use.

## Password spraying and brute-force behavior

The NetExec documentation describes password spraying and brute-force functionality across supported protocols, including controls for jitter and continuing after a success. These are high-impact authentication activities, not ordinary enumeration.

Do not run spraying/brute-force actions as a generic credential check. They require explicit engagement-level action classification, account lockout analysis, rate limits, time windows, monitoring coordination, and a documented stop condition. APTT's catalog entry does not authorize or execute these actions. This chapter intentionally describes the control considerations rather than providing a spray command recipe.

## Local database and workspaces

NetExec creates a local database on first use and stores protocol-specific information, including credentials and collected data. Its documentation describes separate protocol databases and workspaces under the user's `~/.nxc/workspaces` directory, with `nxcdb` as the database interaction utility.

Treat this directory as sensitive assessment data:
- restrict filesystem permissions to the operator account;
- avoid running the tool as root unless required;
- protect backups and exports with the same controls as source data;
- define retention and secure deletion after engagement close;
- never upload the database to a public issue or support request;
- check for secrets before exporting records to CSV or other formats.

Use the documented `nxcdb` help and workspace commands for the installed version. Do not delete the database to fix a connection problem; doing so may destroy evidence and credential records.

## APTT workspace separation

APTT Projects and Engagements are not NetExec workspaces. Keep APTT as the authoritative assessment record: target identity, Scope decision, operator, purpose, evidence provenance, action state, and report links belong in APTT. A NetExec workspace is an external tool's local data partition and does not enforce APTT Scope or approvals.
