---
kb_id: aptt.devsecops.sca.software-supply-chain
title: Software composition and supply-chain security assessment
category: DevSecOps/SCA
tags: [sca, sbom, dependencies, supply-chain, ssdf]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Secure Software Development Framework (SSDF) Version 1.1
    publisher: NIST
    url: https://csrc.nist.gov/pubs/sp/800/218/final
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: OWASP Software Component Verification Standard
    publisher: OWASP
    url: https://owasp.org/projects/software-component-verification-standard
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Software composition and supply-chain security assessment

## Objective
Establish which third-party and first-party components enter a build, how versions are selected, how artifacts are produced, and whether component risks are detected and managed. Dependency scanner output is evidence, not proof of exploitability or supply-chain integrity.

## Review areas
- **Inventory:** direct/transitive dependencies, package manager, lockfiles, vendored code, base images, build tools, plugins, and runtime components.
- **Identity and provenance:** package coordinates, exact version, source registry, checksums/digests, signatures/attestations, and build provenance.
- **Version control:** lockfile consistency, floating ranges, abandoned packages, duplicate versions, and update policy.
- **Vulnerability applicability:** affected range, platform/build conditions, reachable code, distro/vendor backports, mitigations, and exploit evidence.
- **Build pipeline:** trusted runners, pinned actions/plugins, isolated credentials, protected release steps, artifact signing, and separation of build/test/deploy privileges.
- **SBOM lifecycle:** format/version, completeness, generation stage, artifact binding, component identifiers, and reconciliation process.
- **Governance:** ownership, exception expiry, remediation SLAs, license review, and supplier risk.

## Assessment workflow
1. Identify exact source revision and artifact digest.
2. Collect manifests, lockfiles, SBOMs, container digests, build metadata, and scanner output.
3. Normalize package identity using ecosystem-specific coordinates; do not compare only display names.
4. Resolve direct/transitive paths and identify the artifact/runtime where each component is present.
5. Correlate with authoritative advisories. Confirm affected ranges and backport status before creating a vulnerability finding.
6. Review pipeline provenance separately from package CVE results.
7. Record missing SBOM fields, unsupported ecosystems, scanner exclusions, and inaccessible private registries.

## Evidence and interpretation
Retain source revision, package coordinates, lockfile/SBOM hash, artifact digest, scanner/version/database timestamp, advisory IDs, dependency path, affected range, and applicability rationale. Distinguish a development-only dependency from one shipped in production. A CVE match alone does not establish reachable vulnerable code or exploitability.

## APTT integration
Guidance and import/correlation material. APTT must preserve package ecosystem and exact version identifiers; it must not treat a scanner severity or matching package name as confirmed exploitability. No package-manager mutation or CI deployment adapter is implied.
