# Mobile application security testing

## Scope

Assess Android and iOS application packages, platform integration, local storage, cryptography, authentication, transport, IPC/deep links, code/dependencies, resilience, and privacy. Keep platform, build, signing identity, device trust state, and test-account context explicit.

## Assessment workflow

1. Establish package/build provenance and test environment.
2. Map controls to the selected MASVS release and use MASTG procedures.
3. Perform static package/configuration review and dependency analysis.
4. Perform controlled runtime tests on representative devices/emulators.
5. Preserve sanitized evidence and map weaknesses to MASWE/CWE; use CVE only for a specific catalogued vulnerability.
6. Assess backend APIs separately; mobile client controls do not establish server-side authorization.

## Articles

- [Mobile application security assessment using OWASP MASVS and MASTG](MOBILE-APP-TESTING-MASVS.md)

## APTT integration

The current article supports package metadata, manifests, static-analysis output, MASTG evidence, captures, and findings imports. It does not claim built-in Android/iOS decompilation or device-control adapters.
