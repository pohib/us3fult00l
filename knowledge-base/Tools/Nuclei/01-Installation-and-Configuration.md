---
kb_id: aptt.tools.nuclei.installation
title: Nuclei installation and configuration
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

# Nuclei installation and configuration

Install Nuclei from the official ProjectDiscovery release or package and verify binary provenance, version, and platform. Review configuration paths, template storage, and template update behavior. Pin a known template release/commit for reproducible assessments; template content changes independently of the scanner binary. Keep custom templates in a reviewed directory and record hashes. Do not run templates from untrusted repositories without inspecting their requests and code.
