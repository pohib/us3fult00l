---
name: iot-firmware-security
description: Plan authorized IoT and firmware security reviews covering update mechanisms, exposed services, credentials, interfaces, and hardware trust boundaries.
---

# IoT and Firmware Security

Guide authorized review of embedded devices, firmware images, device APIs, and hardware interfaces. It does not provide instructions to compromise devices, bypass safety systems, or access third-party networks.

## When to Use
Use for IoT, routers, cameras, smart devices, firmware, U-Boot, UART, JTAG, SPI, MQTT, CoAP, or embedded Linux.

## Prerequisites
- Device ownership or explicit written authorization.
- Exact model, hardware revision, firmware version, and test boundaries.
- Confirm whether physical teardown or firmware extraction is allowed.
- Use a spare device and isolated network for dynamic testing.

## How to Run
Start with documentation, network inventory, and firmware provenance. Preserve original firmware and hashes before analysis.

## Procedure
1. Identify hardware revision, firmware build, update channel, support lifecycle, and exposed interfaces.
2. Review network services, management endpoints, authentication, TLS, MQTT/CoAP access controls, and segmentation.
3. Review update signing, rollback protection, secure boot, recovery mode, and key management.
4. Analyze firmware filesystem and packages using established static-analysis tools; preserve hashes and extraction logs.
5. Review default credentials, secrets in firmware, debug interfaces, certificates, and insecure services.
6. If physical interfaces are in scope, document UART/JTAG/SPI presence and vendor-approved access procedures.
7. Assess device-to-cloud identity, authorization, telemetry privacy, and update delivery.
8. Validate findings on a spare device and provide vendor-aligned remediation.

## Quick Reference
- Firmware hash: sha256sum firmware.bin
- File identification: file firmware.bin
- Filesystem analysis: Binwalk documentation and isolated extraction workspace
- Network inventory: Nmap on explicitly scoped device addresses
- MQTT/CoAP review: use test broker and synthetic credentials

## Pitfalls
- A debug header is not automatically exploitable.
- Firmware extraction may not reveal runtime secrets or secure boot state.
- Do not short pins, alter flash, or interrupt safety-critical equipment without a dedicated lab procedure.
- Never test against public device fleets or production customer data without explicit scope.

## Verification
Record model/revision, firmware hash, test setup, affected interface, reproducible evidence, impact, vendor remediation, and retest result.
