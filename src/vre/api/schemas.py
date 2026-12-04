"""API request and response schemas."""

from typing import Literal

from pydantic import BaseModel

from vre.core.models import ResearchReport, ScanInput


class AnalyzeRequest(ScanInput):
    """Submit raw scanner output for vulnerability research."""

    enrich: bool = True
    store: bool = True


class AnalyzeResponse(ResearchReport):
    """Normalized research report returned to LLM clients."""


class RecommendationStatusUpdate(BaseModel):
    """Analyst-selected lifecycle status for a APTT recommendation."""

    status: Literal["suggested", "executed", "inconclusive", "completed"]
