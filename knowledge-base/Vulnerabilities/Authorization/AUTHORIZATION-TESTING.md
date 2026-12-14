---
kb_id: aptt.vuln.authorization
title: Authorization testing
category: Vulnerabilities/Authorization
tags: [authorization, access-control, roles]
status: reviewed
version: 2
created: 2026-12-04
updated: 2026-12-05
reviewed: 2026-12-05
review_interval_days: 180
sources:
  - title: OWASP Web Security Testing Guide
    publisher: OWASP
    url: https://wstg.owasp.org/latest/02-Introduction/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: CWE-862: Missing Authorization
    publisher: MITRE
    url: https://cwe.mitre.org/data/definitions/862.html
    source_type: primary
    accessed: 2026-12-05
    reliability: high
  - title: CWE-863: Incorrect Authorization
    publisher: MITRE
    url: https://cwe.mitre.org/data/definitions/863.html
    source_type: primary
    accessed: 2026-12-05
    reliability: high
  - title: CWE-639: Authorization Bypass Through User-Controlled Key
    publisher: MITRE
    url: https://cwe.mitre.org/data/definitions/639.html
    source_type: primary
    accessed: 2026-12-05
    reliability: high
---

# Authorization testing

Authorization determines whether an authenticated or anonymous principal may perform an action on a resource. Build a role/action/resource matrix and compare allowed versus denied operations. Test vertical privilege boundaries, horizontal object ownership, function-level access, tenant boundaries, and state transitions. Use dedicated accounts and synthetic objects. A 403/404 difference is an observation; verify whether data or state was actually exposed/changed. Preserve principal, role, object owner, request, response, and expected policy. Do not equate authentication success with authorization.


## Distinguishing authorization weakness classes

Do not collapse all authorization findings into one generic category. Select the most specific mapping supported by the observed root cause:

| CWE | Distinguishing condition | Evidence needed |
| --- | --- | --- |
| CWE-862 — Missing Authorization | A protected operation is reachable without the required authorization check | Expected policy, requesting principal, protected operation, and repeatable evidence that the check is absent or not invoked |
| CWE-863 — Incorrect Authorization | An authorization decision is performed but evaluates the wrong identity, role, relationship, or policy condition | Intended policy, actual decision path, controlled principal/resource matrix, and repeatable policy mismatch |
| CWE-639 — Authorization Bypass Through User-Controlled Key | A user-controlled object key selects another principal's object without ownership authorization | Distinct principals and object owners, same object request under both principals, and response/state evidence of unauthorized cross-principal access |

A generic mention of authorization, a 403/404 difference, or a changed object identifier is not enough to select one of these CWEs. Keep the candidate unconfirmed until the relevant policy and server-side behavior are evidenced. If the root cause is not yet distinguishable, retain a broader authorization review lead rather than forcing a specific CWE mapping.
