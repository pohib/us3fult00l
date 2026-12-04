---
kb_id: aptt.programming.python.secure-code-review
title: Secure Python code review for web and service applications
category: Programming/Python
tags: [python, secure-code-review, injection, deserialization, secrets, dependencies]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: OWASP Code Review Guide
    publisher: OWASP
    url: https://owasp.org/www-project-code-review-guide/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Python documentation
    publisher: Python Software Foundation
    url: https://docs.python.org/3/library/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Secure Python code review for web and service applications

## Review context
Record repository revision, runtime version, framework, deployment model, dependency lockfiles, entry points, trust boundaries, and available tests. Trace attacker-controlled data from source to sensitive sink. A suspicious API call alone is not proof of an exploitable vulnerability.

## High-value review areas
- **Injection:** SQL, shell, template, LDAP, and log injection. Prefer parameterized APIs and argument arrays; avoid string-built commands and dynamic evaluation.
- **Deserialization and parsing:** do not deserialize untrusted pickle data; bound parser input size/depth and handle malformed encodings safely.
- **Authentication and authorization:** verify server-side checks on every sensitive operation and object; do not rely on hidden UI controls or client-supplied role/owner fields.
- **Filesystem:** normalize and constrain paths, prevent traversal and unsafe temporary-file handling, and avoid following attacker-controlled symlinks where relevant.
- **Secrets and cryptography:** remove embedded credentials, use maintained cryptographic libraries, validate TLS peers, and avoid custom cryptographic constructions.
- **Concurrency and state:** inspect race conditions, shared mutable state, task retries, idempotency, and transaction boundaries.
- **Errors and logging:** avoid exposing secrets/stack traces to users; sanitize untrusted log fields and preserve safe diagnostic context.
- **Dependencies and build:** inspect pinned versions, transitive dependencies, package provenance, build scripts, and dependency confusion risks.

## Review workflow
1. Map request entry points, message consumers, scheduled jobs, CLI/API interfaces, and privileged operations.
2. Identify sensitive sinks: database writes, subprocesses, file access, template rendering, network requests, deserialization, and authorization decisions.
3. Trace taint and validation through helpers, serializers, ORM methods, and framework middleware.
4. Review negative tests and add regression tests for confirmed defects.
5. Run static analysis and dependency checks; triage results manually against reachability and runtime context.
6. Verify deployment settings separately from source-level behavior.
7. Record file/line, data flow, preconditions, impact, evidence, and remediation.

## Evidence and limitations
Preserve commit hash, file/line ranges, minimal reproducible test, dependency versions, and relevant configuration. Static analysis may miss dynamic flows or report unreachable code. A code pattern is a hypothesis until data flow, attacker control, and impact are established. Do not publish secrets in review artifacts.

## APTT integration and maturity
APTT can attach code locations, commit references, SAST/SCA results, and reproducible regression tests to findings. This article is methodology, not a native Python analyzer integration. Tool capability and execution maturity must be read from the registry.
