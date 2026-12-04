---
kb_id: aptt.mobile.masvs.application-testing
title: Mobile application security assessment using OWASP MASVS and MASTG
category: Mobile-Security/Mobile-Application-Testing
tags: [mobile, android, ios, masvs, mastg, maswe, reverse-engineering]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Using the MASVS
    publisher: OWASP
    url: https://mas.owasp.org/MASVS/03-Using_the_MASVS/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Assessment and Certification
    publisher: OWASP
    url: https://mas.owasp.org/MASVS/04-Assessment_and_Certification/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Mobile App Security Testing
    publisher: OWASP
    url: https://mas.owasp.org/MASTG/0x04b-Mobile-App-Security-Testing/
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

# Mobile application security assessment using OWASP MASVS and MASTG

## Standards relationship
Use MASVS as the control baseline, MASWE as a weakness taxonomy, and MASTG as the testing guide/procedure library. Record the exact release or commit used because these resources evolve. MASVS is not a certification by itself and does not cover remote backend endpoints; assess backend APIs separately.

## Scope and setup
Record application name, package/bundle ID, version/build, signing identity, distribution channel, supported OS versions, device model, test account roles, backend endpoints, data classifications, and environment. Identify debug/release, rooted/jailbroken, instrumented, or repackaged state. Keep Android and iOS evidence separate. Obtain package and, where available, source, architecture, API specs, test accounts, and developer context. Identify companion services and third-party SDKs. Protect credentials, signing keys, personal data, and production records.

## MASVS control areas
Map each test to exact control ID and platform:
- **STORAGE:** databases, preferences, files, caches, backups, logs, screenshots, clipboard, Keychain/Keystore.
- **CRYPTO:** cryptographic APIs, key generation/storage, randomness, modes/parameters, certificate validation, custom cryptography.
- **AUTH:** authentication state, token lifecycle, biometrics, session invalidation, re-authentication, authorization enforcement.
- **NETWORK:** TLS, hostname/certificate validation, cleartext traffic, trust anchors, proxy behavior, sensitive data in transit.
- **PLATFORM:** exported components, intents/deep links, URL schemes, IPC, permissions, WebViews, platform APIs.
- **CODE:** input handling, serialization, native boundaries, dependency hygiene, update behavior, debug/test artifacts.
- **RESILIENCE:** anti-tampering, anti-debugging, obfuscation, runtime integrity, reverse-engineering resistance where threat-model justified.
- **PRIVACY:** data minimization, purpose, identifiers, tracking, permission use, retention, deletion behavior.
Use naming/profile definitions from the selected release; do not hardcode legacy profile names when the current standard changes.

## Static analysis
Inspect manifests/plists, entitlements, exported components, permissions, URL handlers, network security config, ATS settings, backup rules, cleartext settings, debug flags, embedded endpoints/certificates, SDKs, native libraries, and dependency inventories. Decompile packages with platform-appropriate tools. Static indicators are hypotheses until runtime behavior and applicability are assessed.

## Dynamic and interactive testing
Use controlled devices/emulators and test accounts. Observe filesystem/database artifacts, logs, IPC, deep links, WebViews, network traffic, authentication transitions, background behavior, and permission prompts. Intercept traffic only in the configured test environment; assess pinning without silently weakening production protections or exposing user traffic. Test role separation and business logic using distinct accounts and controlled records. Record preconditions, device/OS/build, steps, expected/observed behavior, evidence, cleanup, and confidence. Prefer repeatable MASTG test cases and link exact test identifier/version.

## Android review
Review exported activities/services/receivers/providers, intent filters, pending intents, content-provider permissions, package visibility, backup/export settings, runtime permissions, Keystore, network security config, WebView JavaScript/file access, and IPC trust. Evaluate debug/test-only components separately from release artifacts.

## iOS review
Review entitlements, URL schemes/universal links, app groups, Keychain access groups, pasteboard, data protection classes, ATS, background modes, local authentication, universal-link validation, WebView configuration, and inter-app communication. Check sensitive data in backups, logs, crash reports, and shared containers.

## Evidence and coverage
Preserve package hash, signing metadata, version/build, device/OS, sanitized manifest/plist excerpts, test identifiers, proxy captures with secrets redacted, screenshots, logs, and reproducible scripts. Map observations to MASVS control, MASWE weakness where applicable, CWE where justified, and a CVE only when a specific catalogued vulnerability is established. A failed test is not automatically a confirmed vulnerability; an untested control is not a pass.

## Limitations and false positives
Rooted/jailbroken or instrumented devices can alter behavior. Emulator results may not represent hardware-backed keystore, biometrics, attestation, or integrity behavior. Obfuscation/anti-debugging reduces visibility but does not prove secure implementation. A successful TLS handshake does not prove hostname validation or safe application-layer handling. Automated scanners cannot fully verify business logic, authorization, privacy purpose, or all MASVS controls.

## Remediation
Protect sensitive local data, use platform cryptographic APIs and hardware-backed key storage where appropriate, enforce server-side authorization, validate TLS and deep links, minimize exported components/permissions, harden WebViews, remove debug artifacts, maintain dependencies, and minimize personal data collection/retention.

## APTT integration and maturity
Reference/evidence-guidance article. APTT can organize imported APK/IPA metadata, manifests, static-analysis output, MASTG evidence, network captures, and findings. This article does not claim built-in Android/iOS decompilation or device-control adapters. A future adapter must declare platform, package/build identity, device trust state, test-account context, redaction rules, and whether it is static, dynamic, or import-only.

## Related material
- [Mobile testing overview](README.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
- [Web/API testing methodology](../../Methodologies/Penetration-Testing/ENGAGEMENT-ASSESSMENT-LIFECYCLE.md)
