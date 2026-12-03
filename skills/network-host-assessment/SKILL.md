---
name: network-host-assessment
description: Structure authorized network, Linux, Windows, Active Directory and wireless security assessments.
---

# Network and Host Security Assessment

## Scope
Confirm authorized IP ranges, exclusions, scan intensity, maintenance windows, credentials, and whether UDP or intrusive scripts are permitted.

## Network workflow
1. Establish scope and routing assumptions.
2. Perform low-impact host discovery only where allowed.
3. Enumerate TCP/UDP services and versions with Nmap; preserve raw output and XML.
4. Identify exposed management services and trust boundaries.
5. Review service configuration, TLS, authentication, segmentation, and unnecessary exposure.
6. Correlate exact product/version/CPE evidence with vendor advisories and vulnerability databases.
7. Verify suspected issues with non-destructive checks.

## Host review
Separate unauthenticated observations from authenticated configuration review. For Linux, review package provenance, patch state, SSH, sudo, services, permissions, and logging. For Windows, review patch state, local security configuration, exposed services, authentication policy, and event logging.

## Active Directory
For authorized AD assessments, map domain structure, trusts, privileged groups, delegation, authentication policy, service accounts, and common misconfigurations. Use read-only collection first. Do not assume a domain is vulnerable from a tool alert alone.

## Wireless
For authorized wireless assessments, document SSID/security mode, encryption configuration, client isolation, guest network separation, rogue AP controls, and firmware state. Keep testing within explicitly authorized radios and networks.

## Reporting
For each issue include asset, address, service, evidence, impact, confidence, remediation, and retest result. An exposed port or software banner alone is not a confirmed vulnerability.
