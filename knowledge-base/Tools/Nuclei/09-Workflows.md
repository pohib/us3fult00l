---
kb_id: aptt.tools.nuclei.workflows
title: Nuclei workflows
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

# Nuclei workflows

Workflows chain templates based on matching results and can expand the request set. Review every referenced template and branch condition before execution. Verify the workflow's input assumptions, target handling, rate/concurrency settings, and stop behavior. Pin workflow/template revisions and record them in the assessment evidence. A workflow match is still evidence to review, not a confirmed finding by itself.
