---
kb_id: aptt.tools.owasp-zap.context-authentication
title: OWASP ZAP contexts, authentication, and users
category: Tools/OWASP-ZAP
tags: [owasp-zap, context, authentication, session, users, authorization]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: ZAP API reference — authentication
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/api/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP getting started
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/start/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP tips and tricks
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/addons/tips-and-tricks/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP contexts, authentication, and users

## Contexts define an application boundary

A ZAP Context groups URLs using include/exclude patterns and stores application-specific configuration such as authentication, users, and technology information. Use a dedicated Context for each application or clearly separated test boundary. Do not rely on the Sites tree alone as the scope definition.

Include only the intended application hosts and paths. Explicitly exclude logout, account deletion, password reset/change, payment, email/SMS sending, and other state-changing routes when they are not part of the test plan. Review regex behavior against representative URLs before scanning.

## Authentication workflow

ZAP supports multiple authentication approaches. Select the method that matches the application: form-based, HTTP authentication, script-based, browser-based, or other mechanisms available in the installed add-ons/version.

Recommended sequence:
1. Create and validate the Context.
2. Configure the authentication method.
3. Define a test User with the minimum required role.
4. Configure session management and authentication verification.
5. Confirm the login flow succeeds and the session remains valid.
6. Verify that protected pages are reached as the intended user.
7. Confirm logout/session-expiry behavior and ensure the scanner does not silently become unauthenticated.
8. Repeat for each role required by the assessment.

For complex login workflows, use the official authentication decision guidance and test authentication verification strategies. Do not assume a successful login response means the session is valid for all subsequent requests.

## Multi-role authorization testing

Use separate ZAP Users for each role and keep role credentials isolated. Compare the same protected request across roles while preserving request context. A scanner authenticated as an administrator cannot establish that a lower-privileged user is blocked.

For access-control testing, define expected role/resource behavior first. Capture both allowed and denied responses and inspect whether the application leaks data even when it returns an error status. Automated scanning is not a substitute for business-logic authorization tests.

## Secret handling

Do not export Context files, session files, automation plans, or screenshots containing reusable credentials or tokens without review. Protect session storage and backups. Never disable certificate validation globally to make authenticated scanning work; investigate trust and certificate configuration instead.
