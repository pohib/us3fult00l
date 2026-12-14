---
kb_id: aptt.owasp.wstg.assessment-workflow
title: Applying OWASP WSTG to web application assessments
category: OWASP/WSTG
tags: [owasp, wstg, web, api, testing-methodology]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: OWASP Web Security Testing Guide stable
    publisher: OWASP
    url: https://owasp.github.io/www-project-web-security-testing-guide/stable/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: OWASP Web Security Testing Guide project
    publisher: OWASP
    url: https://owasp.org/projects/web-security-testing-guide
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Applying OWASP WSTG to web application assessments

## Purpose and version control
Use WSTG as a structured catalogue of web application test areas and procedures. Record the exact release identifier in each test case; stable/latest links can change. Prefer versioned test identifiers and links in reports. WSTG provides testing guidance, not a guarantee of complete coverage or a substitute for application-specific threat modeling.

## Assessment sequence
1. **Pre-engagement and discovery:** identify application roles, entry points, architecture, trust boundaries, technologies, APIs, and test environment.
2. **Configuration and deployment:** review TLS, headers, exposed files, backup artifacts, administrative interfaces, and deployment settings.
3. **Identity management:** assess account registration, provisioning, recovery, and identity lifecycle.
4. **Authentication:** examine credentials, MFA, login flows, rate limiting, and authentication bypass hypotheses.
5. **Authorization:** test role boundaries, object-level access, function-level access, and tenant separation with controlled accounts/data.
6. **Session management:** evaluate token generation, rotation, expiry, invalidation, cookie attributes, and concurrent sessions.
7. **Input validation:** test injection, parser behavior, file handling, deserialization, and output encoding using bounded payloads.
8. **Error handling and cryptography:** assess error disclosure, key/certificate use, transport, and sensitive-data handling.
9. **Business logic and client-side controls:** test workflow assumptions, replay, state transitions, DOM behavior, and browser-side trust.
10. **API-specific coverage:** include object/function authorization, mass assignment, rate limits, schema validation, and data exposure where applicable.

## Test-case record
For each WSTG test preserve versioned test ID, objective, asset/endpoint, role, preconditions, tooling, steps, expected result, observed result, evidence, impact, cleanup, status, and limitations. Keep "not tested", "not applicable", "blocked", "passed", and "failed" distinct. A test failure is not automatically a confirmed vulnerability; verify the security property and reproduce.

## Safety and evidence
Use dedicated test accounts and synthetic records where possible. Avoid destructive payloads, uncontrolled resource exhaustion, and collection of unrelated personal data. For state-changing tests, define a rollback/cleanup plan. Redact credentials and session tokens from evidence. Record request/response pairs with secrets removed and preserve hashes for larger artifacts.

## Reporting
Map a finding to the most specific weakness supported by evidence. CWE can describe the weakness class; CVE is reserved for a specific catalogued vulnerability. Include affected role/endpoint, preconditions, reproducibility, business impact, evidence, remediation, and retest result. Report coverage gaps and versioned WSTG references.

## APTT integration and maturity
APTT can use WSTG identifiers as test-case metadata and link evidence, findings, and deterministic follow-up tasks. The Core Planner must generate follow-up actions from missing evidence and registered adapters; WSTG links are guidance, not executable integrations. OWASP ZAP-specific knowledge content remains deliberately deferred until APTT is complete.

## Related material
- [Web application vulnerabilities](../../Vulnerabilities/README.md)
- [Django security assessment](../../Frameworks/Django/Security/DJANGO-SECURITY-ASSESSMENT.md)
- [Core command generation](../../00-KB-Core/COMMAND-GENERATION.md)
