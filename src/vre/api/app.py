"""FastAPI application."""

from fastapi import FastAPI, HTTPException

from vre import __version__
from vre.api.schemas import AnalyzeRequest, AnalyzeResponse
from vre.core.exceptions import ScanParseError
from vre.input.parser import parse_scan
from vre.research import research_cves, research_services

app = FastAPI(
    title="Vulnerability Research Engine",
    description=(
        "Parse scanner output and correlate discovered services with vulnerability "
        "intelligence. This service does not execute scans or exploits."
    ),
    version=__version__,
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/v1/parse", response_model=AnalyzeResponse, include_in_schema=False)
@app.post("/v1/analyze", response_model=AnalyzeResponse)
def analyze_endpoint(request: AnalyzeRequest) -> AnalyzeResponse:
    """Accept original pasted scanner output and return normalized fingerprints and evidence-backed vulnerability candidates."""
    try:
        parsed = parse_scan(request)
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    cve_ids = [cve for finding in parsed.findings for cve in finding.cve_ids]
    vulnerabilities, research_warnings, cve_sources = research_cves(cve_ids)
    service_results, service_warnings, service_sources = research_services(parsed.services)
    return AnalyzeResponse(
        parser=parsed.parser,
        services=service_results,
        findings=parsed.findings,
        vulnerabilities=vulnerabilities,
        warnings=[*parsed.warnings, *research_warnings, *service_warnings],
        sources_queried=list(dict.fromkeys([*cve_sources, *service_sources])),
    )
