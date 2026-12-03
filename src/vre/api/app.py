"""FastAPI application."""

from fastapi import FastAPI, HTTPException

from vre import __version__
from vre.api.schemas import AnalyzeRequest, AnalyzeResponse
from vre.core.exceptions import ScanParseError
from vre.input.parser import parse_scan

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


@app.post("/v1/parse", response_model=AnalyzeResponse)
def parse_endpoint(request: AnalyzeRequest) -> AnalyzeResponse:
    """Parse scan output. CVE enrichment is added in a later milestone."""
    try:
        parsed = parse_scan(request)
    except ScanParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return AnalyzeResponse(
        parser=parsed.parser,
        services=[{"fingerprint": service, "candidates": [], "notes": []}
                  for service in parsed.services],
        warnings=parsed.warnings,
        sources_queried=[],
    )
