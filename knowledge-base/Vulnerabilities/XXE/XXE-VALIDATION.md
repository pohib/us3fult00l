---
kb_id: aptt.vuln.xxe
title: XML external entity validation
category: Vulnerabilities/XXE
tags: [xxe, xml, parser]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: OWASP Web Security Testing Guide
    publisher: OWASP
    url: https://wstg.owasp.org/latest/02-Introduction/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# XML external entity validation

XXE can occur when an XML parser resolves attacker-controlled external entities or DTDs. Identify the XML parser, content type, parser configuration, and processing path. Start with a harmless local test entity in a lab; do not reference local secrets or internal network addresses. Out-of-band callbacks require a controlled endpoint and explicit scope. Distinguish entity expansion, external retrieval, and denial-of-service behaviors. Record raw XML, parser response, callback evidence, and parser version. Prefer disabling external entity resolution and DTD processing when not required.
