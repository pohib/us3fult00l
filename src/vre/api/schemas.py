"""API request and response schemas."""

from typing import Literal

from pydantic import BaseModel, Field

from vre.core.models import ResearchReport, ScanInput


class AnalyzeRequest(ScanInput):
    """Submit raw scanner output for vulnerability research."""

    enrich: bool = True
    store: bool = True
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)


class AnalyzeResponse(ResearchReport):
    """Normalized research report returned to LLM clients."""


class RecommendationStatusUpdate(BaseModel):
    """Analyst-selected lifecycle status for a APTT recommendation."""

    status: Literal["suggested", "executed", "inconclusive", "completed"]


class ProjectCreateRequest(BaseModel):
    """Create a persistent project workspace."""

    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)


class EngagementCreateRequest(BaseModel):
    """Create an engagement with its own assessment context."""

    name: str = Field(min_length=1, max_length=120)
    objective: str = Field(default="", max_length=2000)
    assessment_profile: Literal["black_box", "gray_box", "white_box", "mixed"] = "black_box"
    operating_mode: Literal["manual", "assisted", "automated"] = "manual"
    scope: dict[str, list[str]] | None = None


class EngagementStatusUpdate(BaseModel):
    """Update an engagement lifecycle state."""

    status: Literal["active", "closed", "archived"]


class ProjectStatusUpdate(BaseModel):
    """Update a project lifecycle state."""

    status: Literal["active", "archived"]
