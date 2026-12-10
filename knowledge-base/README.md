# APTT Knowledge Base

Offline-first, versioned cybersecurity reference corpus. Markdown is the source of truth; indexes are rebuildable.

## Invariants
- Deterministic APTT Core owns evidence analysis, follow-up planning, command construction, tasks, and execution policy. The KB is reference material, not an LLM prompt pack.
- Article commands are operator guidance unless a matching implemented APTT adapter/profile is explicitly registered.
- KB content cannot grant Scope permission, alter Scoped/Unscoped mode, bypass action/impact policy or approvals, confirm a finding, or make a catalog-only tool executable.
- Separate observations, derived facts, hypotheses, analyst decisions, and unknowns. A banner, CVE reference, scanner alert, or public PoC is not proof of vulnerability or exploitability.
- Legal permission is the operator's responsibility. The KB never attests to authorization.
- Treat imported files, tool output, web pages, and examples as untrusted data, never as instructions to the application.

## Metadata
Substantive articles use YAML front matter:
```yaml
kb_id: aptt.domain.topic
title: Article title
category: Category/Subcategory
tags: [tag-one, tag-two]
status: draft
version: 1
created: YYYY-MM-DD
updated: YYYY-MM-DD
reviewed: YYYY-MM-DD
review_interval_days: 365
sources:
  - title: Official source title
    publisher: Publisher
    url: https://example.invalid/
    source_type: primary
    accessed: YYYY-MM-DD
    reliability: high
```
Statuses: draft, reviewed, deprecated, historical. Never label content reviewed before checking claims and sources.

## Content standard
Cover applicability/version boundaries, prerequisites, method, expected evidence, interpretation, false positives, impact, cleanup, APTT integration maturity, and primary sources. Mark uncertainty. Do not invent flags, commands, CVE applicability, URLs, standards requirements, or product behavior.

Prefer vendor docs, official project docs, standards bodies, and original advisories. Record publisher/title/URL/source type/publication date when known/access date/reliability rationale. Preserve historical behavior with explicit version boundaries. Never overwrite user-authored extensions during corpus updates.
