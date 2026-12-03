---
name: web-api-assessment
description: Plan authorized web application and API assessments using OWASP testing guidance and reproducible evidence.
---

# Web Application and API Assessment

## Scope first
Confirm target scope, allowed test accounts, excluded paths, rate limits, test window, and whether state-changing tests are permitted. If scope is missing, ask before proposing intrusive actions.

## Method
1. Map entry points, roles, authentication flows, APIs, and trust boundaries.
2. Identify technologies and versions using low-impact observations; treat fingerprints as tentative.
3. Build a test matrix for authentication, sessions, authorization, input handling, business logic, file handling, configuration, and API controls.
4. Prioritize relevant OWASP WSTG and OWASP API Security Top 10 cases.
5. For each test, record preconditions, role, request, expected secure behavior, actual response, evidence, impact, and remediation.
6. Validate access-control findings with distinct roles or ownership contexts where possible.
7. Avoid destructive payloads, data modification, denial of service, or access to unrelated users' data.
8. Correlate scanner findings with manual evidence; scanners alone do not prove exploitability.

## Test case format
ID and title; verified OWASP reference; preconditions and role; request/action; expected result; actual result; evidence and endpoint; severity rationale; remediation; retest status.

## Output
Give reproducible steps and exact request examples with placeholders for secrets. Distinguish confirmed findings, likely issues, and unverified scanner alerts. Prefer minimal-impact validation and include remediation.
