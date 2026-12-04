---
kb_id: aptt.mobile.masvs.assessment
title: Mobile application security assessment with OWASP MASVS
category: Mobile-Security/Mobile-Application-Testing
tags: [mobile, android, ios, masvs, mastg, appsec]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: About the Mobile Application Security Verification Standard
    publisher: OWASP
    url: https://mas.owasp.org/MASVS/02-Frontispiece/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Using the MASVS
    publisher: OWASP
    url: https://mas.owasp.org/MASVS/03-Using_the_MASVS/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: OWASP Mobile Application Security project
    publisher: OWASP
    url: https://owasp.org/projects/mobile-application-security
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Mobile application security assessment with OWASP MASVS

## Assessment model

Use MASVS as the control baseline and MASTG as the testing guide. Select controls based on application architecture, platform, data sensitivity, deployment model, and threat model. Record the exact app version/build, package or bundle identifier, signing identity, OS/device version, and test environment.

## Coverage areas

- **Storage:** local databases, preferences, files, caches, backups, logs, clipboard, and keychain/keystore use.
- **Cryptography:** platform cryptographic APIs, key generation/storage, random number generation, algorithms, and lifecycle.
- **Authentication and authorization:** login/session lifecycle, biometric integration, local authorization assumptions, token handling, and backend enforcement.
- **Network:** TLS validation, certificate handling, cleartext traffic, endpoint configuration, and sensitive-data transport.
- **Platform interaction:** exported components, deep links, URL schemes, intents, IPC, permissions, WebViews, and inter-app data exchange.
- **Code quality:** input validation, unsafe deserialization, dependency versions, debug configuration, and error handling.
- **Resilience:** tamper/repackaging detection, debugging resistance, and runtime integrity controls where justified by the threat model.
- **Privacy:** data minimization, consent, identifiers, analytics, permissions, retention, and third-party SDK behavior.

## Testing workflow

1. Inventory application artifacts, versions, signing information, manifests/plists, dependencies, and associated backend endpoints.
2. Perform static review of configuration, permissions, exported components, embedded secrets, storage APIs, network security settings, and dependency inventory.
3. Perform dynamic testing on a controlled device/emulator with test accounts and synthetic data.
4. Observe network requests and verify transport protections without collecting unrelated user data.
5. Test authorization boundaries and deep-link/component entry points using only the supplied test identities and agreed application scope.
6. Map each test to a MASVS control and MASTG procedure; retain exact build/device/tool versions and reproducible evidence.
7. Report client-side findings separately from backend/API findings. Apply an appropriate API/web standard to remote endpoints.

## Evidence quality

Preserve the tested artifact hash, build metadata, device/OS, test account role, steps, sanitized request/response, screenshots or logs, expected versus actual behavior, and control mapping. Avoid storing production tokens, personal data, or unrelated device contents. A static string that resembles a secret is a lead; validate whether it is active and privileged before classifying it.

## Interpretation limits

MASVS is a mobile-client security baseline; it does not replace backend API assessment. A control may be not applicable, partially implemented, or untestable in the available environment. Record the reason and coverage limitation rather than marking it passed. Obfuscation or anti-tamper controls do not replace secure storage, authentication, authorization, or transport protections.

## APTT integration

Reference guidance only. APTT must retain app artifact provenance and platform/build context, and must not infer that a mobile test adapter exists merely because MASVS/MASTG material is present.
