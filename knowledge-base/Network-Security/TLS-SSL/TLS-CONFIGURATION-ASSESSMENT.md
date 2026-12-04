---
kb_id: aptt.network.tls.configuration-assessment
title: TLS and certificate configuration assessment
category: Network-Security/TLS-SSL
tags: [tls, ssl, certificates, pki, openssl, transport-security]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Mozilla SSL Configuration Generator and guidelines
    publisher: Mozilla
    url: https://ssl-config.mozilla.org/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# TLS and certificate configuration assessment

## Scope
Assess protocol versions, cipher negotiation, certificate chain, hostname validation, key parameters, renewal, and service-specific TLS behavior. Record hostname/IP, port, SNI, vantage point, timestamp, client profile, and whether a proxy or load balancer terminates TLS. TLS findings are endpoint- and configuration-specific.

## Collection
- Identify TLS-enabled services and alternate ports; confirm the correct SNI/virtual host.
- Capture negotiated protocol, cipher suite, key exchange, certificate chain, SANs, validity, issuer, signature algorithm, key type/size, and stapling where observable.
- Test from representative client profiles; a server can negotiate different settings depending on client capabilities.
- Review redirects, HSTS, mixed content, STARTTLS upgrades, and application-specific certificate pinning/validation where relevant.
- Compare public endpoints with internal service-to-service paths when in scope.

## Interpretation
Distinguish protocol support from actual negotiation. A weak suite being offered does not prove every client uses it; a strong suite negotiated by one client does not prove all clients are safe. A certificate being trusted does not prove correct hostname validation by the application. Expiry, chain errors, weak keys, obsolete protocols, and missing HSTS have different impact and prerequisites.

## Assessment workflow
1. Resolve endpoint identity and SNI; avoid scanning unrelated virtual hosts.
2. Collect handshake/certificate evidence using a controlled client and an approved TLS inspection tool.
3. Test supported protocol versions and cipher suites without excessive connection rates.
4. Validate chain, hostname, dates, key parameters, and intermediate delivery.
5. Review STARTTLS downgrade behavior and plaintext fallback where relevant.
6. Compare configuration to a documented client compatibility baseline.
7. Re-test after remediation from the same vantage point and client profile.

## Evidence and false positives
Preserve raw handshake/transcript, certificate chain, tool/version, client profile, DNS result, SNI, and timestamp. Consider TLS interception, CDN/load-balancer differences, split-horizon DNS, and client-specific policy. Do not report a cipher as exploitable solely because it appears in a list; establish protocol negotiation and realistic impact.

## Remediation
Disable obsolete protocol versions and weak suites consistent with client compatibility, deploy valid certificate chains, automate renewal, use appropriate key sizes/signatures, enforce hostname validation in clients, configure HSTS where suitable, and monitor certificate expiry and unexpected changes.

## APTT integration and maturity
Reference and evidence guidance. APTT can import TLS scanner output and certificate artifacts; native execution must be represented by an explicit registered adapter/profile. Store the vantage point and SNI to avoid treating observations from different endpoints as contradictory.

## Related material
- [Network discovery and coverage](../../Network-Pentesting/Network-Discovery/NETWORK-DISCOVERY-AND-COVERAGE.md)
- [OpenSSL tool guidance](../../Tools/OpenSSL/README.md)
