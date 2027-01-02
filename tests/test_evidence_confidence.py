from __future__ import annotations

from vre.core.models import PoCReference, SourceEvidence, VulnerabilityCandidate
from vre.correlation.evidence_confidence import score_candidate_evidence


def test_evidence_score_explains_all_independent_source_factors() -> None:
    candidate = VulnerabilityCandidate(
        cve_id="CVE-2025-12345",
        affected="unknown",
        nvd_configurations=[{"nodes": []}],
        evidence=[
            SourceEvidence(source="NVD", url="https://nvd.nist.gov/vuln/detail/CVE-2025-12345"),
            SourceEvidence(
                source="NVD CPE applicability",
                url="https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
            ),
            SourceEvidence(
                source="GitHub Security Advisories",
                url="https://github.com/advisories/GHSA-ABCD-1234-EFGH",
            ),
            SourceEvidence(
                source="CISA KEV",
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            ),
        ],
        poc_references=[
            PoCReference(
                source="GitHub repository search",
                url="https://github.com/example/poc",
                title="Unverified public reference",
            ),
            PoCReference(
                source="Exploit-DB",
                url="https://www.exploit-db.com/exploits/12345",
                title="Unverified Exploit-DB reference",
            ),
        ],
    )

    score, factors = score_candidate_evidence(candidate)

    assert score == 100
    assert len(factors) == 8
    assert candidate.affected == "unknown"
    assert any("unvalidated" in factor for factor in factors)


def test_evidence_score_does_not_promote_a_scanner_identifier_to_applicability() -> None:
    candidate = VulnerabilityCandidate(
        cve_id="CVE-2025-12345",
        affected="unknown",
        evidence=[
            SourceEvidence(
                source="NVD",
                url="https://nvd.nist.gov/vuln/detail/CVE-2025-12345",
            ),
            SourceEvidence(
                source="GitHub Security Advisories",
                url="https://github.com/advisories/GHSA-ABCD-1234-EFGH",
            ),
            SourceEvidence(
                source="CISA KEV",
                url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            ),
        ],
    )

    score, factors = score_candidate_evidence(candidate)

    assert score == 65
    assert len(factors) == 4
    assert candidate.affected == "unknown"


def test_evidence_score_is_zero_without_source_corroboration() -> None:
    score, factors = score_candidate_evidence(
        VulnerabilityCandidate(cve_id="CVE-2025-12345")
    )
    assert score == 0
    assert factors == []
