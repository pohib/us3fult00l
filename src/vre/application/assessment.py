"""Shared application workflow for importing scanner evidence into an engagement."""

from __future__ import annotations

from pathlib import Path

from vre.api.schemas import AnalyzeRequest
from vre.core.exceptions import ScanParseError
from vre.core.models import MAX_SCAN_INPUT_CHARS, ResearchReport, ServiceResearch
from vre.follow_up import generate_follow_up_recommendations
from vre.input.parser import parse_scan
from vre.research import research_components, research_cves, research_services
from vre.storage import get_engagement, get_recommendation_statuses, save_report


def import_scan_report(
    raw_text: str,
    *,
    input_format: str = "auto",
    source_name: str = "scanner output",
    engagement_id: str | None = None,
    enrich: bool = False,
    store: bool = True,
) -> tuple[int | None, ResearchReport]:
    """Parse scanner output, retain provenance, and persist it as a report.

    This application service is shared by the explicit CLI and interactive
    workspace. Network enrichment is opt-in for interactive imports.
    """
    if len(raw_text) > MAX_SCAN_INPUT_CHARS:
        raise ValueError(
            f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit"
        )
    if engagement_id is not None:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError(f"unknown engagement: {engagement_id}")
        if engagement.status != "active":
            raise ValueError("cannot analyze into a non-active engagement")

    parsed = parse_scan(
        AnalyzeRequest(
            raw_text=raw_text,
            format=input_format,
            source_name=source_name,
        )
    )
    cve_ids = [cve for finding in parsed.findings for cve in finding.cve_ids]
    if enrich:
        vulnerabilities, research_warnings, cve_sources = research_cves(cve_ids)
        service_results, service_warnings, service_sources = research_services(parsed.services)
        component_research, component_warnings, component_sources = research_components(
            parsed.components
        )
    else:
        vulnerabilities, research_warnings, cve_sources = [], [], []
        service_results = [
            ServiceResearch(fingerprint=service) for service in parsed.services
        ]
        service_warnings, service_sources = [], []
        component_research, component_warnings, component_sources = [], [], []

    recommendations = generate_follow_up_recommendations(
        parsed.services,
        parsed.hosts,
        service_results if enrich else [],
        service_warnings,
        service_sources,
        parsed.findings,
        vulnerabilities,
    )
    saved_statuses = get_recommendation_statuses(
        [item.recommendation_id for item in recommendations], engagement_id
    )
    for recommendation in recommendations:
        if recommendation.recommendation_id in saved_statuses:
            recommendation.status = saved_statuses[recommendation.recommendation_id]

    report = ResearchReport(
        engagement_id=engagement_id,
        parser=parsed.parser,
        source_name=parsed.source_name,
        source_sha256=parsed.source_sha256,
        source_content=parsed.source_content if parsed.sbom_document is not None else None,
        services=service_results,
        hosts=parsed.hosts,
        findings=parsed.findings,
        components=parsed.components,
        sbom_document=parsed.sbom_document,
        component_research=component_research,
        vulnerabilities=vulnerabilities,
        warnings=[
            *parsed.warnings, *research_warnings, *service_warnings, *component_warnings
        ],
        sources_queried=list(dict.fromkeys(
            [*cve_sources, *service_sources, *component_sources]
        )),
        recommendations=recommendations,
    )
    report_id = save_report(report) if store else None
    return report_id, report


def import_scan_report_file(
    input_path: str | Path,
    *,
    input_format: str = "auto",
    engagement_id: str,
    enrich: bool = False,
) -> tuple[int, ResearchReport]:
    """Read a bounded local scanner artifact and import it into one engagement."""
    path = Path(input_path).expanduser()
    with path.open("r", encoding="utf-8", newline="") as stream:
        raw_text = stream.read(MAX_SCAN_INPUT_CHARS + 1)
    return import_scan_report(
        raw_text,
        input_format=input_format,
        source_name=str(path),
        engagement_id=engagement_id,
        enrich=enrich,
    )
