---
kb_id: aptt.wireless.wifi.security-assessment
title: Wi-Fi security assessment
category: Wireless-Security/WiFi
tags: [wifi, wlan, 802.11, access-point, wireless]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Guidelines for Securing Wireless Local Area Networks (WLANs)
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/153/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Wi-Fi security assessment

## Scope and inventory
Record authorized physical locations, SSIDs, BSSIDs, access-point/controller models and firmware, radio bands/channels, authentication modes, client populations, guest/enterprise networks, and owners. Treat a discovered SSID/BSSID as an observation requiring attribution; nearby networks may belong to third parties.

## Review areas
- **Authentication:** WPA2/WPA3 mode, enterprise authentication, certificate validation, credential lifecycle, and transition/compatibility modes.
- **Access points/controllers:** management-plane exposure, administrator roles, firmware support, configuration backup, secure management protocols, and logging.
- **Segmentation:** guest/client isolation, separation from management and internal networks, routing/firewall policy, and access to sensitive services.
- **Client security:** managed profiles, certificate validation, auto-join behavior, saved networks, and endpoint posture.
- **Radio and physical environment:** placement, coverage beyond intended boundaries, rogue/unauthorized AP detection, and physical access to network equipment.
- **Monitoring:** authentication failures, association/deauthentication events, configuration changes, rogue AP alerts, and time synchronization.

## Assessment workflow
1. Confirm authorized premises, test window, allowed SSIDs/BSSIDs, and non-target/neighbor exclusions.
2. Collect AP/controller configuration and inventory using approved administrative access.
3. Passively observe the authorized RF environment and map observed radios to known inventory.
4. Verify authentication and segmentation with designated test clients and accounts.
5. Review management interfaces, firmware status, logging, and alert handling.
6. Record coverage limits such as inaccessible APs, unobserved channels, encrypted telemetry, and unknown client populations.

## Evidence and interpretation
Retain sanitized controller exports, AP firmware/model, SSID/BSSID, channel/band, security mode, test client profile, authentication outcome, reachability results, timestamps, and hashes. A visible SSID does not establish network accessibility. A WPA mode label does not prove certificate validation, strong credential policy, or correct segmentation.

## Safety and APTT integration
Do not deauthenticate clients, impersonate access points, capture unrelated user traffic, or disrupt radio service during passive inventory. Active validation must be explicitly scoped and use designated test clients. This article is guidance only; it does not imply an Aircrack-ng or wireless execution adapter.
