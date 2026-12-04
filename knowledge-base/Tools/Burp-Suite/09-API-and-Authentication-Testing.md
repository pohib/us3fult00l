---
kb_id: aptt.tools.burp-suite.api-auth
title: Burp API and authentication testing
category: Tools/Burp-Suite
tags: [burp-suite, web, http, api]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Burp Suite documentation
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/contents
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Burp Proxy
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/desktop/tools/proxy
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Burp Target Scope
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/desktop/tools/target/scope
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Burp API and authentication testing

Import an API definition only after checking that its servers, paths, and environments match the selected assessment target. Review OpenAPI/GraphQL schemas for sensitive operations and authentication requirements. Use dedicated accounts for each role and record token/session context without storing secrets in notes. Test object-level and function-level authorization by comparing equivalent requests across roles and object ownership; do not infer access control from HTTP status alone. Check session expiry, token rotation, CSRF requirements, and logout behavior. API discovery/import does not automatically make every referenced host in scope. APTT currently treats Burp output as import/evidence, not a remote Burp execution adapter.
