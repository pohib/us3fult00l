---
name: mobile-application-security
description: Plan authorized Android and iOS application security reviews, including APK or IPA inspection, storage, network traffic, and platform controls.
---

# Mobile Application Security

Guide manual mobile app security testing and interpretation. The user runs commands and supplies artifacts or output; this skill does not install apps, access devices, or execute tests.

## When to Use
Use for Android, iOS, APK, AAB, IPA, ADB, Frida, MobSF, app transport security, deep links, WebViews, or mobile API questions.

## Prerequisites
- App owner authorization and test build.
- Device/emulator details and OS version.
- Test accounts and API scope.
- Do not request signing keys, production credentials, or personal user data.

## How to Run
Start with static review, then controlled dynamic testing on a dedicated emulator or test device. Keep platform-specific steps separate.

## Procedure
1. Identify package/bundle ID, version, signing details, minimum OS, permissions, exported components, entitlements, and embedded SDKs.
2. Android: inspect manifest, exported activities/services/receivers/providers, network security config, cleartext policy, backup settings, WebViews, deep links, and local data storage.
3. iOS: inspect Info.plist, entitlements, URL schemes, associated domains, ATS exceptions, keychain use, pasteboard behavior, and app group containers.
4. Review API authentication, authorization, token lifecycle, certificate validation, and sensitive-data exposure.
5. Test local storage, logs, screenshots, clipboard, IPC, deep links, and WebView boundaries with synthetic test data.
6. Use MobSF reports as leads and validate findings manually.
7. Document reproducible evidence and platform-specific remediation.

## Quick Reference
- Android package inventory: adb shell pm list packages
- Android app metadata: aapt dump badging <app.apk>
- Android manifest and resources: apkanalyzer
- Static/dynamic report: MobSF in an isolated lab
- iOS artifact inspection: use approved tooling and a test device; do not bypass production device protections.

## Pitfalls
- Emulator behavior may differ from physical devices.
- A certificate pinning observation alone is not proof of a security defect.
- Obfuscation is not a security control.
- Do not extract or reuse real user tokens or private data.
- Do not provide jailbreak/root persistence or stealth instructions.

## Verification
Tie each finding to a specific app version, platform version, component or endpoint, reproducible test, evidence, impact, and fix.
