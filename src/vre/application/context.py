"""Shared application service for the active Project and Engagement context."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from vre.application.context_store import (
    ASSESSMENT_STAGE_IDS,
    WorkspaceContext,
    WorkspaceContextStore,
)


@dataclass(frozen=True, slots=True)
class ResolvedWorkspaceContext:
    """Persisted context resolved against the current application database."""

    context: WorkspaceContext
    project: Any | None
    engagement: Any | None
    notice: str | None = None


class WorkspaceContextService:
    """Resolve and update the user's active workspace context for every interface."""

    def __init__(
        self,
        *,
        store: WorkspaceContextStore | None = None,
        get_project: Callable[[str], Any | None] | None = None,
        get_engagement: Callable[[str], Any | None] | None = None,
        set_engagement_active_stage: Callable[[str, str | None], Any] | None = None,
    ) -> None:
        self.store = store or WorkspaceContextStore()
        if get_project is None or get_engagement is None:
            from vre.storage import get_engagement as storage_get_engagement
            from vre.storage import get_project as storage_get_project

            get_project = get_project or storage_get_project
            get_engagement = get_engagement or storage_get_engagement
        if set_engagement_active_stage is None:
            from vre.storage import set_engagement_active_stage as storage_set_active_stage

            set_engagement_active_stage = storage_set_active_stage
        self._get_project = get_project
        self._get_engagement = get_engagement
        self._set_engagement_active_stage = set_engagement_active_stage

    def restore(self) -> ResolvedWorkspaceContext:
        """Load persisted IDs and safely resolve or repair stale references."""
        context = self.store.load()
        if context.project_id is None:
            return ResolvedWorkspaceContext(context, None, None)
        project = self._get_project(context.project_id)
        if project is None:
            self.store.clear()
            return ResolvedWorkspaceContext(
                WorkspaceContext(), None, None,
                "Saved Project no longer exists; cleared the active context.",
            )
        if context.engagement_id is None:
            return ResolvedWorkspaceContext(context, project, None)
        engagement = self._get_engagement(context.engagement_id)
        if engagement is None or engagement.project_id != project.project_id:
            repaired = WorkspaceContext(project_id=project.project_id)
            self.store.save(repaired)
            return ResolvedWorkspaceContext(
                repaired, project, None,
                "Saved Engagement is unavailable or belongs to another Project; "
                "restored Project only.",
            )
        database_stage = getattr(engagement, "active_stage_id", None)
        if database_stage in ASSESSMENT_STAGE_IDS:
            if context.stage_id != database_stage:
                context = WorkspaceContext(
                    project_id=project.project_id,
                    engagement_id=engagement.engagement_id,
                    stage_id=database_stage,
                )
                self.store.save(context)
        elif (
            context.stage_id is not None
            and getattr(engagement, "status", "active") == "active"
        ):
            updated_engagement = self._set_engagement_active_stage(
                engagement.engagement_id, context.stage_id
            )
            if updated_engagement is not None:
                engagement = updated_engagement
        return ResolvedWorkspaceContext(context, project, engagement)

    def select(
        self, project_id: str, engagement_id: str | None = None
    ) -> ResolvedWorkspaceContext:
        """Validate ownership and persist the selected Project/Engagement pair."""
        project = self._get_project(project_id)
        if project is None:
            raise ValueError("Project was not found.")
        engagement = None
        if engagement_id is not None:
            engagement = self._get_engagement(engagement_id)
            if engagement is None or engagement.project_id != project.project_id:
                raise ValueError(
                    "Engagement was not found in the selected Project."
                )
        # A corrupt local context must not prevent the operator from selecting
        # a valid Project/Engagement and recovering the workspace.
        try:
            previous = self.store.load()
        except ValueError:
            self.store.clear()
            previous = WorkspaceContext()
        selected_engagement_id = engagement.engagement_id if engagement else None
        stage_id = (
            previous.stage_id
            if previous.project_id == project.project_id
            and previous.engagement_id == selected_engagement_id
            else None
        )
        context = WorkspaceContext(
            project_id=project.project_id,
            engagement_id=selected_engagement_id,
            stage_id=stage_id,
        )
        self.store.save(context)
        return ResolvedWorkspaceContext(context, project, engagement)

    def select_stage(self, stage_id: str | None) -> ResolvedWorkspaceContext:
        """Persist or leave the selected stage while preserving its workspace."""
        if stage_id is not None and stage_id not in ASSESSMENT_STAGE_IDS:
            raise ValueError(f"Unknown assessment stage: {stage_id}")
        context = self.store.load()
        if context.project_id is None or context.engagement_id is None:
            raise ValueError("Select an active Engagement before saving its assessment stage.")
        project = self._get_project(context.project_id)
        engagement = self._get_engagement(context.engagement_id)
        if project is None or engagement is None or engagement.project_id != project.project_id:
            raise ValueError("The active Engagement is unavailable; select it again.")
        if getattr(engagement, "status", "active") != "active":
            raise ValueError("Only an active Engagement can change its selected stage.")
        updated = WorkspaceContext(
            project_id=project.project_id,
            engagement_id=engagement.engagement_id,
            stage_id=stage_id,
        )
        persisted_engagement = self._set_engagement_active_stage(
            engagement.engagement_id, stage_id
        )
        if persisted_engagement is not None:
            engagement = persisted_engagement
        self.store.save(updated)
        return ResolvedWorkspaceContext(updated, project, engagement)

    def save(self, context: WorkspaceContext) -> None:
        """Persist a context already selected by a trusted application workflow."""
        if context.project_id is None:
            self.clear()
            return
        self.select(context.project_id, context.engagement_id)
        if context.stage_id is not None:
            self.select_stage(context.stage_id)

    def clear(self) -> None:
        """Clear the active context from local user configuration."""
        self.store.clear()
