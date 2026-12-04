---
kb_id: aptt.wireless.bluetooth.le-security-assessment
title: Bluetooth Low Energy security assessment
category: Wireless-Security/Bluetooth-BLE
tags: [bluetooth, ble, bluetooth-low-energy, pairing, bonding, gatt, privacy, wireless]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: not-reviewed
review_interval_days: 180
sources:
  - title: Bluetooth Core Specification — Architecture, Security overview
    publisher: Bluetooth SIG
    url: https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v7.0/out/en/architecture%2C-change-history%2C-and-conventions/architecture--arch-.html
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Bluetooth Core 7.0 feature overview
    publisher: Bluetooth SIG
    url: https://www.bluetooth.com/bluetooth-core-7-0-feature-overview/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Bluetooth Low Energy security assessment

## Purpose and safety boundary

Assess BLE devices, mobile applications, gateways, and embedded products using devices and radio environments explicitly included in the engagement. Begin with passive observation and vendor documentation. Active connection, pairing, GATT writes, firmware updates, replay testing, interference, and denial-of-service experiments are separate actions with different operational impact; do not infer that permission to inspect a device permits disruptive radio testing.

Record device owner, physical location, hardware model, firmware, Bluetooth controller/host stack, mobile OS and application version, test device identity, radio environment, and collection time. Use a dedicated test device and avoid pairing with nearby third-party devices.

## BLE security model

Keep these concepts distinct:
- Pairing establishes shared security material and negotiates security properties.
- Bonding stores keys for later trusted connections.
- Authentication verifies that peers possess expected key material; strength depends on pairing method and interaction model.
- Encryption protects link confidentiality; it does not by itself establish that the peer is the intended device.
- Message integrity protects against unauthorized modification within the relevant security mode.
- Privacy uses address-randomization mechanisms to reduce passive tracking, but application payloads or stable identifiers can still reveal identity.

Review negotiated security level, pairing method, key size, bonding behavior, key distribution, and whether sensitive GATT characteristics require an appropriate authenticated and encrypted link. Do not treat the presence of a pairing prompt as proof of secure pairing.

## Device and service inventory

1. Identify the target device from manufacturer documentation, product labels, owner-provided identifiers, and a controlled discovery session.
2. Record advertised services, service UUIDs, manufacturer data, appearance, flags, and connection parameters. Treat advertised names and UUIDs as claims, not authenticated identity.
3. Enumerate GATT services and characteristics only on the test device or an explicitly included device. Record UUID, properties, descriptors, permissions, and whether access requires encryption, authentication, or authorization.
4. Map each characteristic to its application function and data classification. Identify device-control, firmware, diagnostic, identity, location, and personal-data interfaces.
5. Compare the observed service surface with vendor documentation and the intended product feature set.

## Pairing, bonding, and key management

Review whether the device uses LE Secure Connections where supported, whether the association model provides authenticated MITM protection, and whether Just Works is used for sensitive functions. Just Works pairing does not provide MITM authentication. Numeric Comparison and Passkey Entry depend on correct user verification; document the actual interaction and user interface.

Inspect pairing policy, bond database protection, key lifecycle and deletion, reset behavior, debug/factory modes, unauthenticated access to sensitive GATT operations, and whether keys are reused across devices contrary to product design.

Do not extract keys from devices or mobile backups unless that collection is explicitly required, controlled, and safely handled. Prefer configuration evidence, protocol metadata, and vendor-provided test interfaces.

## GATT authorization and application-layer security

Link-layer encryption is not a substitute for application authorization. Verify that:
- Sensitive characteristics enforce required security properties on every relevant operation.
- Read, write, notify, and indicate permissions are considered separately.
- The device validates command ranges, state transitions, and caller context.
- Firmware-update and configuration operations authenticate the update source and validate integrity before activation.
- Mobile applications do not trust a device name, advertised UUID, or cached bond as sufficient authorization for a privileged action.
- Sensitive data is minimized and not exposed through advertisements, logs, debug characteristics, or unauthenticated notifications.

Use test values and reversible state changes only. Avoid changing safety-critical actuator settings or firmware on production devices.

## Privacy and tracking

Assess whether advertising payloads, GATT responses, application telemetry, or cloud synchronization expose persistent identifiers, user data, location, or device ownership. Address randomization alone does not guarantee privacy if another stable identifier is transmitted. Record whether observed identifiers are stable across sessions and whether that behavior is expected by the product design.

## Evidence and interpretation

Capture timestamps, adapter/controller details, tool and version, channel/environment notes, advertisement and GATT metadata, negotiated pairing/security properties, application version, and hashes of exported artifacts. Minimize capture duration and redact personal data. Separate observed advertisement from authenticated identity, pairing requested from pairing completed, bond record present from a secure current connection, encrypted connection from authenticated peer identity, characteristic visible from operation authorized, and protocol weakness from demonstrated product impact.

False positives include vendor-specific UUIDs misidentified by public databases, random/private addresses changing between observations, cached GATT data, OS-level permission behavior, and security properties that vary by controller or firmware version. A passive capture cannot establish all negotiated link-layer properties.

## Remediation and retesting

Use authenticated pairing appropriate to the user interaction, enforce encryption/authentication for sensitive characteristics, authorize operations at the application layer, protect bond material, validate firmware signatures and rollback policy, minimize advertisement data, and remove debug services from production builds. Retest with a clean bond state and a documented supported device/OS matrix. Verify controls after reset, firmware update, and re-pairing.

## APTT integration and maturity

Reference-only assessment guidance. This article does not imply a Bluetooth adapter or radio execution capability in APTT. A future adapter must distinguish passive capture from active connection and state-changing operations, bind each device to the engagement, preserve adapter/controller metadata, and expose explicit impact controls. Imported BLE captures and GATT inventories should retain raw artifact provenance and normalized device/service evidence. Deterministic Core planning can identify missing pairing, authorization, privacy, and firmware evidence without an LLM.

## Related material
- [Bluetooth BLE category overview](README.md)
- [Wi-Fi security assessment](../WiFi/WIFI-SECURITY-ASSESSMENT.md)
- [IoT device cybersecurity assessment](../../Hardware-IoT-Security/IoT/DEVICE-CYBERSECURITY-ASSESSMENT.md)
- [Core evidence collection](../../00-KB-Core/EVIDENCE-COLLECTION.md)
