---
kb_id: aptt.vuln.file-upload
title: File upload security testing
category: Vulnerabilities/File-Upload
tags: [upload, file-validation, storage]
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

# File upload security testing

Assess extension allowlists, content-type trust, file signatures, parser behavior, filename normalization, size limits, archive extraction, storage location, retrieval authorization, and malware scanning. Use harmless test files and non-executable content. Check whether uploaded objects are publicly retrievable, served from the application origin, interpreted by a server, or processed asynchronously. Test archive path traversal only with benign markers in a lab. Preserve upload request, server response, stored object metadata, and retrieval behavior. Do not upload malware or destructive polyglots to production.
