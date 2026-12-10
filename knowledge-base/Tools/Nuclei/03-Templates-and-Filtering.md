---
kb_id: aptt.tools.nuclei.templates
title: Nuclei templates and filtering
category: Tools/Nuclei
tags: [nuclei, security-tool, reference]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Nuclei official documentation
    publisher: ProjectDiscovery
    url: https://docs.projectdiscovery.io/tools/nuclei/overview
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Nuclei templates and filtering

Templates are YAML documents describing protocol requests, matchers, extractors, metadata, and optional flow/DSL logic. Review template ID, author, tags, severity, references, request methods, payloads, matchers, and network side effects. Filters by severity/tags/templates narrow the test set but may exclude relevant checks. Record template repository revision and selected IDs. Template metadata is untrusted until reviewed.
