---
kb_id: aptt.network.dns.security-assessment
title: DNS infrastructure security assessment
category: Network-Security/DNS
tags: [dns, dnssec, recursion, zone-transfer, cache, resolver]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: DNSSEC overview and configuration
    publisher: Cloudflare
    url: https://developers.cloudflare.com/registrar/get-started/enable-dnssec/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# DNS infrastructure security assessment

## Scope
Identify authoritative zones, recursive resolvers, forwarders, split-horizon views, DNS hosting providers, internal namespaces, and client networks. Record vantage point, resolver, query type, timestamp, and whether results are cached or authoritative.

## Security review
- Verify authoritative server inventory, registrar delegation, NS consistency, and zone ownership.
- Review recursion exposure and access policy; distinguish public authoritative service from recursive resolver behavior.
- Assess zone-transfer restrictions and dynamic update authentication/authorization.
- Review DNSSEC signing, DS delegation, key rollover, validation at recursive resolvers, and failure handling.
- Inspect CAA and relevant records for service ownership, email security, and certificate issuance context.
- Review resolver logging, query privacy, response filtering, cache behavior, and protection against unauthorized configuration changes.
- Map internal/external split DNS and identify inconsistent records or unintended information disclosure.

## Assessment workflow
1. Establish in-scope domain/zone and authorized DNS vantage points.
2. Query authoritative NS/SOA and representative record types; preserve TTL and resolver identity.
3. Verify DNSSEC chain from DS through DNSKEY/RRSIG and distinguish unsigned zones from validation failures.
4. Test recursion and zone-transfer behavior only against designated infrastructure and at bounded rates.
5. Compare internal and external answers where both views are in scope.
6. Correlate DNS evidence with certificate, web, mail, cloud, and asset inventories.

## Evidence and false positives
Preserve raw query/response, resolver, flags, TTL, source address, timestamp, and DNSSEC validation state. Cached data and split-horizon responses can differ legitimately. A failed DNSSEC validation can be caused by stale delegation, clock/configuration problems, or transient propagation; reproduce before reporting. Do not treat an unusual record as malicious without ownership/context.

## Remediation
Restrict recursion and zone transfers, authenticate dynamic updates, maintain consistent delegation, deploy DNSSEC where appropriate, protect registrar and DNS-provider accounts with MFA, monitor record changes, and retain resolver/authoritative logs.

## APTT integration and maturity
APTT can import DNS enumeration and validation artifacts and correlate names with assets. This article does not imply a native DNS mutation capability; any future active checks must use explicitly scoped resolvers and domains.
