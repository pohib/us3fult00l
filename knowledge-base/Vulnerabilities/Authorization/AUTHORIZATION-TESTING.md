---
kb_id: aptt.vuln.authorization
title: Authorization testing
category: Vulnerabilities/Authorization
tags: [authorization, access-control, roles]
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

# Authorization testing

Authorization determines whether an authenticated or anonymous principal may perform an action on a resource. Build a role/action/resource matrix and compare allowed versus denied operations. Test vertical privilege boundaries, horizontal object ownership, function-level access, tenant boundaries, and state transitions. Use dedicated accounts and synthetic objects. A 403/404 difference is an observation; verify whether data or state was actually exposed/changed. Preserve principal, role, object owner, request, response, and expected policy. Do not equate authentication success with authorization.
