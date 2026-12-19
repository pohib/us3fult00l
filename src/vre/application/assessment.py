"""Shared application workflow for importing scanner evidence into an engagement."""

from __future__ import annotations

import hashlib
from pathlib import Path

from vre.api.schemas import AnalyzeRequest
from vre.core.models import (
    MAX_SCAN_INPUT_CHARS,
    ParseResult,
    ResearchReport,
    ServiceResearch,
)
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
    stderr_text: str | None = None,
    record_evidence: bool = False,
    actor: str = "aptt-manual-operator",
) -> tuple[int | None, ResearchReport]:
    """Parse scanner output, retain provenance, and persist it as a report.

    This application service is shared by the explicit CLI and interactive
    workspace. Network enrichment is opt-in for interactive imports.
    """
    if len(raw_text) > MAX_SCAN_INPUT_CHARS:
        raise ValueError(
            f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit"
        )
    if stderr_text is not None and len(stderr_text) > MAX_SCAN_INPUT_CHARS:
        raise ValueError(
            f"stderr exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit"
        )
    if record_evidence and (not store or engagement_id is None):
        raise ValueError(
            "Evidence recording requires a saved report attached to an active Engagement."
        )
    if engagement_id is not None:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError(f"unknown engagement: {engagement_id}")
        if engagement.status != "active":
            raise ValueError("cannot analyze into a non-active engagement")

    if raw_text.strip():
        parsed = parse_scan(
            AnalyzeRequest(
                raw_text=raw_text,
                format=input_format,
                source_name=source_name,
            )
        )
    elif stderr_text and stderr_text.strip():
        parsed = ParseResult(
            parser="manual_stderr",
            source_name=source_name,
            source_sha256=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
            source_content=raw_text,
            services=[],
            warnings=[
                "No stdout was supplied; this report retains stderr-only diagnostics."
            ],
        )
    else:
        raise ValueError("Provide scanner stdout or stderr before importing a report.")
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
        source_content=parsed.source_content,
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
    stderr_sha256 = None
    if stderr_text:
        stderr_sha256 = hashlib.sha256(stderr_text.encode("utf-8")).hexdigest()
        report.warnings.append(
            f"Operator-supplied stderr (sha256={stderr_sha256}):\\n{stderr_text}"
        )
    report_id = save_report(report) if store else None
    if record_evidence and report_id is not None and engagement_id is not None:
        from vre.storage import (
            append_evidence_record,
            get_engagement_findings,
            list_asset_observations,
            list_assets,
        )

        source_ref = f"report:{report_id}"
        evidence_context = {
            "parser": report.parser,
            "report_id": report_id,
            "source_sha256": report.source_sha256,
            "stderr_sha256": stderr_sha256,
        }
        for record in get_engagement_findings(engagement_id):
            if record.last_report_id != report_id:
                continue
            append_evidence_record(
                engagement_id,
                subject_kind="finding",
                subject_id=record.finding_id,
                evidence_kind="observation",
                outcome="observed",
                source="manual_scanner_import",
                actor=actor,
                source_ref=source_ref,
                observed_at=report.generated_at,
                context=evidence_context,
            )
        for item in list_assets(engagement_id):
            asset = item["asset"]
            for observation in list_asset_observations(
                asset.asset_id, engagement_id
            ):
                if observation.source_ref != source_ref:
                    continue
                append_evidence_record(
                    engagement_id,
                    subject_kind="asset",
                    subject_id=asset.asset_id,
                    evidence_kind="observation",
                    outcome="observed",
                    source="manual_scanner_import",
                    actor=actor,
                    source_ref=source_ref,
                    observed_at=observation.observed_at,
                    context={
                        **evidence_context,
                        "asset_observation_id": observation.observation_id,
                    },
                )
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
