"""Shared context preparation for direct, standalone lifecycle-stage entry."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

_STAGE_ENTRY_POINTS = {
    "engagement_setup": "campaign_planning",
    "external_reconnaissance": "external_reconnaissance",
    "vulnerability_research": "vulnerability_research",
    "poc_engineering": "exploit_poc",
    "initial_access": "initial_access",
    "internal_reconnaissance": "internal_reconnaissance",
    "privilege_escalation_research": "privilege_escalation",
    "persistence_research": "persistence_assessment",
    "post_exploitation_research": "post_exploitation",
    "lateral_movement_pivot_research": "lateral_movement",
    "cleanup_recovery": "cleanup_recovery",
    "reporting": "reporting",
}


@dataclass(frozen=True)
class StandaloneAssessmentContext:
    """Resolved persistent context prepared for a standalone stage."""

    project: Any
    engagement: Any
    created_project: bool
    created_engagement: bool


def prepare_standalone_assessment_context(
    stage_id: str,
    *,
    context_service: Any | None = None,
    active_project: Any | None = None,
    active_engagement: Any | None = None,
    project_loader: Callable[[], Sequence[Any]] | None = None,
    project_creator: Callable[..., Any] | None = None,
    engagement_loader: Callable[[str], Sequence[Any]] | None = None,
    engagement_creator: Callable[..., Any] | None = None,
) -> StandaloneAssessmentContext:
    """Prepare/reuse internal workspace records without a manual campaign wizard.

    Manual operation, a low-impact profile, and unscoped mode are convenience
    defaults, not ceilings. The operator can change operating mode, impact
    profile, Scope mode, and Stealth Strategy in the shared Engagement settings.
    Unscoped mode means no target allowlist is applied; it does not assert legal
    authorization or add an application-specific permission gate.
    """
    if stage_id not in _STAGE_ENTRY_POINTS:
        raise ValueError(f"Unsupported standalone assessment stage: {stage_id}")

    from vre.application.context import WorkspaceContextService
    from vre.storage import (
        create_engagement,
        create_project,
        list_engagements,
        list_projects,
    )

    context_service = context_service or WorkspaceContextService()
    project_loader = project_loader or list_projects
    project_creator = project_creator or create_project
    engagement_loader = engagement_loader or (
        lambda project_id: list_engagements(project_id=project_id)
    )
    engagement_creator = engagement_creator or create_engagement

    if active_engagement is not None and active_engagement.status == "active":
        return StandaloneAssessmentContext(
            project=active_project,
            engagement=active_engagement,
            created_project=False,
            created_engagement=False,
        )

    project = active_project
    created_project = False
    if project is None:
        project = next(
            (
                item for item in project_loader()
                if item.name == "Standalone Assessments" and item.status == "active"
            ),
            None,
        )
        if project is None:
            project = project_creator(
                "Standalone Assessments",
                "APTT-managed workspace for independent lifecycle-stage assessments.",
            )
            created_project = True

    stage_title = stage_id.replace("_", " ").title()
    engagement_name = f"Standalone · {stage_title}"
    engagement = next(
        (
            item for item in engagement_loader(str(project.project_id))
            if item.name == engagement_name and item.status == "active"
        ),
        None,
    )
    created_engagement = False
    if engagement is None:
        engagement = engagement_creator(
            str(project.project_id),
            engagement_name,
            objective=f"Independent assessment stage: {stage_title}",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="unscoped",
            execution_impact_profile="low_impact",
            lifecycle_entry_point=_STAGE_ENTRY_POINTS[stage_id],
        )
        created_engagement = True

    selected = context_service.select(
        str(project.project_id), str(engagement.engagement_id)
    )
    return StandaloneAssessmentContext(
        project=selected.project,
        engagement=selected.engagement,
        created_project=created_project,
        created_engagement=created_engagement,
    )
