"""Shared evidence-gap and coverage projection for network scan reports."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from vre.core.models import (
    CoverageDimension,
    CoverageSummary,
    EvidenceGapRecord,
    Finding,
    FollowUpRecommendation,
    HostFingerprint,
    ServiceFingerprint,
)


def build_network_evidence_summary(
    *,
    engagement_id: str | None,
    parser: str,
    source_sha256: str | None,
    services: Sequence[ServiceFingerprint],
    hosts: Sequence[HostFingerprint],
    findings: Sequence[Finding],
    recommendations: Sequence[FollowUpRecommendation],
) -> tuple[list[EvidenceGapRecord], CoverageSummary]:
    """Project deterministic network follow-ups into shared evidence-gap records.

    The projection describes missing evidence only. It does not promote scanner
    output to a confirmed vulnerability or imply exhaustive network coverage.
    """
    report_identity = source_sha256 or parser
    source_ref = (
        f"report-sha256:{source_sha256}"
        if source_sha256
        else f"network-report:{parser}"
    )
    gaps: list[EvidenceGapRecord] = []
    for recommendation in recommendations:
        material = (
            f"network|{report_identity}|{recommendation.recommendation_id}"
        )
        gap_id = hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
        slug = re.sub(
            r"[^a-z0-9]+",
            "_",
            recommendation.objective.casefold(),
        ).strip("_")[:96] or "network_evidence"
        recommendation.evidence_gap_id = gap_id
        recommendation.source_domain = "network"
        recommendation.source_ref = source_ref
        gaps.append(
            EvidenceGapRecord(
                gap_id=gap_id,
                engagement_id=engagement_id,
                domain="network",
                source_type="normalized_scan_report",
                source_ref=source_ref,
                gap_type=slug,
                subject_refs=[recommendation.target],
                required_evidence=list(dict.fromkeys([
                    *recommendation.missing_data,
                    recommendation.expected_evidence,
                ])),
                conditions=[recommendation.reason],
                provenance={
                    "parser": parser,
                    "source_sha256": source_sha256,
                    "recommendation_id": recommendation.recommendation_id,
                    "tool": recommendation.tool,
                    "tool_executable": recommendation.tool_executable,
                },
                confirmation_status="not_confirmed",
            )
        )

    evidence_count = len(services) + len(hosts) + len(findings)
    gap_count = len(gaps)
    dimension_status = (
        "partial" if evidence_count == 0
        else "assessed_with_gaps" if gap_count
        else "assessed"
    )
    dimension = CoverageDimension(
        domain="network",
        status=dimension_status,
        evidence_record_count=evidence_count,
        unresolved_gap_count=gap_count,
        notes=[
            "Coverage reflects only hosts, services, findings, and follow-up gaps "
            "present in this imported report.",
            "A missing host or service record is not proof that the corresponding "
            "network surface was tested or absent.",
            "Recommendations are evidence requests, not confirmed vulnerabilities.",
        ],
    )
    overall_status = (
        "partial" if dimension_status == "partial"
        else "assessed_with_gaps" if gap_count
        else "assessed"
    )
    coverage = CoverageSummary(
        dimensions=[dimension],
        overall_status=overall_status,
        assessed_domains=["network"] if evidence_count else [],
        domains_with_gaps=["network"] if gap_count else [],
        interpretation=(
            "Network coverage summarizes only the evidence represented in this "
            "report. It does not establish exhaustive host or port coverage, "
            "vulnerability applicability, exploitability, or confirmation."
        ),
    )
    return gaps, coverage
