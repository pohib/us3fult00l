---
kb_id: aptt.iot.device-cybersecurity-assessment
title: IoT device cybersecurity assessment
category: Hardware-IoT-Security/IoT
tags: [iot, embedded, device-inventory, firmware, lifecycle]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Foundational Cybersecurity Activities for IoT Product Manufacturers
    publisher: NIST
    url: https://csrc.nist.gov/pubs/ir/8259/r1/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: IoT Device Cybersecurity Capability Core Baseline
    publisher: NIST
    url: https://csrc.nist.gov/pubs/ir/8259/a/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# IoT device cybersecurity assessment

## Establish device identity and lifecycle
Record manufacturer, model, hardware revision, serial/device identifier, firmware version/build, deployment location, network identity, owner, support status, and update channel. Identify whether the device is production, lab, safety-critical, or decommissioned. Preserve chain of custody for acquired firmware or hardware samples.

## Capability review
Use the NIST IoT capability baseline as a structured starting point:
- **Device identification:** unique logical/physical identity and device distinguishability.
- **Device configuration:** authorized configuration changes and secure configuration lifecycle.
- **Data protection:** confidentiality/integrity for stored and transmitted data, including key handling.
- **Logical access to interfaces:** authentication/authorization for local, network, debug, and management interfaces.
- **Software update:** authenticated delivery, integrity verification, rollback behavior, and support lifecycle.
- **Cybersecurity state awareness:** ability to expose security-relevant state and report failures or unexpected changes.
- **Device security:** baseline protections appropriate to device function and deployment environment.

Also assess manufacturer documentation, vulnerability disclosure, support/patch commitments, third-party components, cloud dependencies, and decommissioning/reset behavior.

## Assessment workflow
1. Inventory devices and map them to owners, network segments, gateways, and cloud services.
2. Obtain firmware through an approved source; record hash, signature, acquisition method, and compatibility.
3. Review exposed interfaces and documented protocols; distinguish physical, local-network, and remote-management access.
4. Examine update design, trust anchors, version policy, rollback controls, and end-of-life status.
5. Review default credentials, unique identity provisioning, secrets storage, and administrative access.
6. Validate segmentation and telemetry using passive or explicitly permitted checks.
7. Document safety impact before any test that could interrupt a device or physical process.

## Evidence and limitations
Preserve model/revision, firmware hash, configuration export, interface inventory, protocol observations, update metadata, vendor advisories, and collection context. A firmware version string may be spoofed or may not map to the binary actually running. A documented feature is not proof it is enabled in the deployed configuration.

## Safety and APTT integration
Do not perform destructive tests, firmware flashing, reset, fuzzing, or physical-interface manipulation on production or safety-critical devices without a separately approved test setup. APTT guidance only: this article does not imply an IoT discovery, firmware, or hardware execution adapter.
