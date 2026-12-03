"""API request and response schemas."""

from vre.core.models import ResearchReport, ScanInput


class AnalyzeRequest(ScanInput):
    """Submit raw scanner output for vulnerability research."""


class AnalyzeResponse(ResearchReport):
    """Normalized research report returned to LLM clients."""
