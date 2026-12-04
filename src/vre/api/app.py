"""FastAPI application."""

import ipaddress
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.responses import Response

from vre import __version__
from vre.api.schemas import AnalyzeRequest, AnalyzeResponse, RecommendationStatusUpdate
from vre.comparison import compare_reports
from vre.core.exceptions import ScanParseError
from vre.core.models import ServiceResearch
from vre.follow_up import generate_follow_up_recommendations
from vre.input.parser import parse_scan
from vre.research import research_cves, research_services
from vre.storage import (
    get_recommendation_statuses,
    get_report,
    list_reports,
    recommendation_exists,
    save_report,
    update_recommendation_status,
)

app = FastAPI(
    title="Automated Penetration Testing Toolkit",
    description=(
        "Parse scanner output and correlate discovered services with vulnerability "
        "intelligence. This service does not execute scans or exploits."
    ),
    version=__version__,
)


@app.middleware("http")
async def enforce_loopback_clients(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Reject remote clients even if the ASGI server was bound to a public interface."""
    client = request.client
    try:
        is_loopback = client is not None and ipaddress.ip_address(client.host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        return JSONResponse(
            status_code=403,
            content={"detail": "APTT API is loopback-only until authentication is implemented."},
        )
    return await call_next(request)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/v1/parse", response_model=AnalyzeResponse, include_in_schema=False)
@app.post("/v1/analyze", response_model=AnalyzeResponse)
def analyze_endpoint(request: AnalyzeRequest) -> AnalyzeResponse:
    """Accept pasted scanner output and return normalized findings and candidates."""
    try:
        parsed = parse_scan(request)
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if request.enrich:
        cve_ids = [cve for finding in parsed.findings for cve in finding.cve_ids]
        vulnerabilities, research_warnings, cve_sources = research_cves(cve_ids)
        service_results, service_warnings, service_sources = research_services(
            parsed.services
        )
    else:
        vulnerabilities, research_warnings, cve_sources = [], [], []
        service_results = [
            ServiceResearch(fingerprint=item) for item in parsed.services
        ]
        service_warnings, service_sources = [], []
    recommendations = generate_follow_up_recommendations(
        parsed.services,
        parsed.hosts,
        service_results,
        service_warnings,
        service_sources,
    )
    saved_statuses = get_recommendation_statuses(
        [item.recommendation_id for item in recommendations]
    )
    for recommendation in recommendations:
        if recommendation.recommendation_id in saved_statuses:
            recommendation.status = saved_statuses[recommendation.recommendation_id]

    report = AnalyzeResponse(
        parser=parsed.parser,
        source_name=parsed.source_name,
        source_sha256=parsed.source_sha256,
        services=service_results,
        hosts=parsed.hosts,
        findings=parsed.findings,
        vulnerabilities=vulnerabilities,
        warnings=[*parsed.warnings, *research_warnings, *service_warnings],
        sources_queried=list(dict.fromkeys([*cve_sources, *service_sources])),
        recommendations=recommendations,
    )
    if request.store:
        save_report(report)
    return report


@app.get("/v1/reports")
def reports_endpoint(limit: int = 20) -> dict[str, object]:
    """List recent locally stored research reports."""
    return {"reports": list_reports(limit)}


@app.get("/v1/reports/{before_id}/compare/{after_id}")
def compare_reports_endpoint(before_id: int, after_id: int) -> dict[str, object]:
    """Compare two saved reports and return added, removed, and changed records."""
    before = get_report(before_id)
    after = get_report(after_id)
    if before is None or after is None:
        raise HTTPException(status_code=404, detail="One or both reports were not found")
    return compare_reports(before, after)


@app.get("/v1/reports/{report_id}", response_model=AnalyzeResponse)
def report_endpoint(report_id: int) -> AnalyzeResponse:
    """Return one complete report from local history."""
    report = get_report(report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return AnalyzeResponse.model_validate(report.model_dump())



@app.put("/v1/recommendations/{recommendation_id}/status")
def recommendation_status_endpoint(
    recommendation_id: str,
    request: RecommendationStatusUpdate,
) -> dict[str, str]:
    """Persist an analyst-selected lifecycle status for a recommendation."""
    if not recommendation_id or len(recommendation_id) > 64:
        raise HTTPException(status_code=422, detail="Invalid recommendation ID")
    if not recommendation_exists(recommendation_id):
        raise HTTPException(status_code=404, detail="Recommendation not found")
    update_recommendation_status(recommendation_id, request.status)
    return {
        "recommendation_id": recommendation_id,
        "status": request.status,
    }
