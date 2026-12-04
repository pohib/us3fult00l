---
kb_id: aptt.vuln.path-traversal
title: Path traversal testing
category: Vulnerabilities/Path-Traversal
tags: [path-traversal, file-access, normalization]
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

# Path traversal testing

Path traversal attempts to escape an intended directory through path separators, encoded segments, alternate separators, or normalization differences. Identify the exact parameter and server-side file operation before testing. Use a harmless known test file in a lab; avoid reading secrets, credentials, or operating-system files. Compare raw input, decoded/normalized path, application response, and file access evidence. Consider archive extraction and double-decoding separately. A blocked payload or generic error does not prove the implementation is safe.
