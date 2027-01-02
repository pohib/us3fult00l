"""Explainable source-evidence coverage scoring for CVE research candidates."""

from __future__ import annotations

from vre.core.models import VulnerabilityCandidate


def score_candidate_evidence(
    candidate: VulnerabilityCandidate,
) -> tuple[int, list[str]]:
    """Score corroborating research evidence, never target applicability or exploitability."""
    sources = {item.source.strip().casefold() for item in candidate.evidence}
    score = 0
    factors: list[str] = []
    families: set[str] = set()

    if any(source == "nvd" for source in sources):
        score += 25
        families.add("nvd")
        factors.append("NVD CVE record (+25)")
    if any("nvd cpe" in source for source in sources):
        score += 15
        families.add("nvd")
        factors.append("NVD CPE research evidence (+15)")
    if candidate.nvd_configurations:
        score += 10
        families.add("nvd")
        factors.append("Structured NVD configuration tree (+10)")
    if "github security advisories" in sources:
        score += 15
        families.add("github_security_advisories")
        factors.append("Reviewed GitHub Security Advisory (+15)")
    if "cisa kev" in sources:
        score += 10
        families.add("cisa_kev")
        factors.append("CISA KEV exploitation context (+10)")
    if any(
        reference.source == "GitHub repository search"
        for reference in candidate.poc_references
    ):
        score += 5
        factors.append("Public GitHub PoC metadata (+5; unvalidated)")
    if any(reference.source == "Exploit-DB" for reference in candidate.poc_references):
        score += 5
        factors.append("Exploit-DB metadata (+5; unvalidated)")
    if len(families) >= 3:
        score += 15
        factors.append("Corroboration across three independent source families (+15)")

    return min(score, 100), factors
