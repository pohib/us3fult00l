---
kb_id: aptt.owasp.api.security-assessment
title: OWASP API Security Top 10 assessment workflow
category: OWASP/API-Security
tags: [owasp, api, rest, graphql, authorization, authentication]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: OWASP API Security Top 10
    publisher: OWASP
    url: https://api-security.owasp.org/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: OWASP API Top 10 developer guide
    publisher: OWASP
    url: https://devguide.owasp.org/en/07-training-education/07-api-top-ten/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# OWASP API Security Top 10 assessment workflow

## Scope and inventory
Identify API products, versions, base URLs, environments, gateways, schemas, authentication methods, service accounts, consumers, and data classifications. Inventory REST, GraphQL, gRPC, WebSocket, and asynchronous interfaces where present. Record deprecated/undocumented endpoints and distinguish public, partner, internal, and administrative APIs.

## Core test areas
- **Object-level authorization:** use separate test principals and controlled records to verify access is checked for each object and tenant.
- **Authentication:** examine token issuance, validation, expiry, revocation, MFA context, credential recovery, and service-to-service identity.
- **Property-level authorization:** test excessive data exposure and mass assignment; verify sensitive fields are not returned or writable to unauthorized roles.
- **Resource consumption:** assess pagination, batch sizes, upload limits, expensive queries, rate limits, and concurrency using bounded tests.
- **Function-level authorization:** verify privileged operations and administrative routes enforce server-side role checks.
- **Sensitive business flows:** identify automation or abuse paths that bypass intended business constraints.
- **SSRF:** review URL-fetching, webhook, import, preview, and callback features; use controlled destinations and non-destructive validation.
- **Configuration and inventory:** inspect CORS, TLS, error handling, debug endpoints, API versions, and shadow/legacy endpoints.
- **Unsafe API consumption:** assess trust in upstream responses, schema validation, redirects, TLS verification, and dependency boundaries.

## Workflow
1. Obtain API specification and map it against observed traffic; identify undocumented differences.
2. Build an endpoint matrix of method, path, authentication, role, object, input fields, data sensitivity, and expected policy.
3. Establish test principals with distinct roles/tenants and synthetic records.
4. Test authentication and object/function/property authorization before attempting exploit chains.
5. Review input validation, serialization, query construction, outbound requests, and upstream trust.
6. Apply rate-limited resource tests in a controlled environment; avoid production exhaustion.
7. Preserve sanitized requests/responses and correlate each test with a specific endpoint and principal.
8. Retest after remediation using the same identities and records.

## Evidence and interpretation
Capture method/path, request ID, principal/role, tenant/object identifiers (pseudonymized), response status, relevant fields, timestamps, and expected/observed authorization. A 200 response alone is not proof of unauthorized data exposure; confirm the returned object and sensitivity. Distinguish gateway behavior from application authorization.

## APTT integration and maturity
APTT can map API findings to OWASP API risk identifiers and link evidence, roles, endpoints, and deterministic follow-up tasks. WSTG/API guidance does not imply a native API crawler or execution adapter. The Planner must use evidence gaps and registered capabilities rather than LLM-generated commands.
