---
name: wireless-security-assessment
description: Structure authorized Wi-Fi security reviews covering encryption, authentication, segmentation, rogue access point defenses, and client isolation.
---

# Wireless Security Assessment

This skill supports authorized wireless configuration reviews and lab testing. It does not provide instructions to disrupt networks, capture credentials, or access third-party wireless traffic.

## When to Use
Use for Wi-Fi, 802.11, WPA2/WPA3, 802.1X, EAP, access points, guest networks, roaming, or wireless segmentation.

## Prerequisites
- Written authorization identifying SSIDs, BSSIDs, physical area, radios, and test window.
- Confirm permitted active testing and whether client devices are in scope.
- Use test clients and accounts.

## How to Run
Begin with passive configuration inventory and access-point administration evidence. Perform active validation only within the approved test scope.

## Procedure
1. Inventory SSIDs, BSSIDs, channels, bands, AP models, firmware, and controller versions.
2. Review WPA2/WPA3 mode, cipher suites, PMF/802.11w, WPS, 802.1X/EAP configuration, and certificate validation.
3. Verify guest/client isolation, VLAN mapping, routing boundaries, and access to management interfaces.
4. Review onboarding, enterprise identity, certificate lifecycle, and deauthentication protection.
5. Assess rogue AP detection and response using approved test equipment and non-disruptive simulations.
6. Review AP firmware lifecycle, management-plane exposure, default accounts, logging, and backups.
7. Record observations and safe validation evidence.

## Quick Reference
- Linux interface inventory: iw dev
- Radio capabilities: iw list
- Link status: iw dev <interface> link
- Regulatory domain: iw reg get
- Use controller exports and AP configuration backups as primary evidence.

## Pitfalls
- SSID visibility does not indicate security strength.
- WPA3 transition mode requires careful compatibility review.
- A guest SSID does not prove guest isolation.
- Do not deauthenticate clients, crack credentials, or impersonate production APs outside an explicitly approved lab.

## Verification
Validate isolation using designated test clients and approved destinations; record source/destination VLANs, expected policy, observed result, and remediation.
