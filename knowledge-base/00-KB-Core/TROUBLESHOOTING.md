---
kb_id: aptt.core.troubleshooting
title: Structured troubleshooting for APTT assessments
category: 00-KB-Core
tags: [troubleshooting, diagnostics, task-lifecycle, parsers]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: NIST SP 800-115
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/115/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Structured troubleshooting for APTT assessments

## Diagnostic order
Identify failing layer (input, parser, enrichment, correlation, planner, GUI/CLI, DB, queue, worker, adapter, network, target); capture error/environment/version/task/Engagement/artifact IDs; reproduce with smallest sanitized input; inspect raw artifact and immutable events; change one variable; run narrow regression then integration test; record root cause and fix.

## Parser
Confirm format/encoding, size/truncation, XML/JSON validity, schema version, warnings, and partial records. Preserve valid evidence when one record is malformed. Add a sanitized fixture for every bug.

## Research
Distinguish source timeout/rate limit from no-match. Record unavailable sources. Use bounded retries/backoff. Missing NVD/GitHub/KEV results do not prove no advisory or exploit exists.

## Planner
Inspect evidence gap, Engagement binding, target identity, dedup key, recommendation status, capability maturity, and exact execution profile. Guidance-only commands cannot be queued as executable adapter tasks. Suppress redundant recommendations when evidence already exists.

## Task/Worker
Inspect task snapshot and append-only events before retrying. Distinguish awaiting_operator, awaiting_approval, queued, running, succeeded, failed, and cancelled. Check worker health, leases, cancellation, adapter readiness, tool version, timeouts, output bounds, and artifact persistence. There is no hard retry-attempt cap; attempt counters are audit/diagnostic metadata only.

## Scope/policy
Confirm Engagement and explicit Scoped/Unscoped mode. Scoped checks current persisted policy and exact target/action/port. Unscoped bypasses only target allowlist matching; action/impact controls, approvals, audit, and execution limits remain. Do not infer legal authorization and never disable Scope Gate as a workaround.

## Database/deployment
Check health, DB URL, migrations, logs, disk, and persistent volume. Do not delete PostgreSQL volume or recreate the database as routine repair. Verify backup and use documented non-destructive recovery.

A useful report includes symptoms, impact, reproduction, versions, task/event/artifact IDs, root cause, corrective change, regression test, and remaining uncertainty.
