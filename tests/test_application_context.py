from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from vre.application.context import WorkspaceContextService
from vre.application.context_store import WorkspaceContext, WorkspaceContextStore


def test_context_store_reads_schema_v1_and_upgrades_on_save(tmp_path) -> None:
    path = tmp_path / "workspace-context.json"
    path.write_text(
        json.dumps({
            "schema_version": 1,
            "project_id": "project-1",
            "engagement_id": "engagement-1",
        }),
        encoding="utf-8",
    )
    store = WorkspaceContextStore(path)

    restored = store.load()
    assert restored == WorkspaceContext("project-1", "engagement-1", None)

    store.save(WorkspaceContext("project-1", "engagement-1", "reporting"))
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload == {
        "schema_version": 2,
        "project_id": "project-1",
        "engagement_id": "engagement-1",
        "stage_id": "reporting",
    }


def test_workspace_context_rejects_stage_without_engagement_or_unknown_stage() -> None:
    with pytest.raises(ValueError, match="requires an active Engagement"):
        WorkspaceContext(project_id="project-1", stage_id="reporting")

    with pytest.raises(ValueError, match="Unknown assessment stage"):
        WorkspaceContext(
            project_id="project-1",
            engagement_id="engagement-1",
            stage_id="unknown_stage",
        )


def test_context_service_persists_stage_and_preserves_it_for_same_engagement(tmp_path) -> None:
    project = SimpleNamespace(project_id="project-1")
    engagement = SimpleNamespace(
        engagement_id="engagement-1", project_id="project-1"
    )
    other_engagement = SimpleNamespace(
        engagement_id="engagement-2", project_id="project-1"
    )
    projects = {"project-1": project}
    engagements = {
        "engagement-1": engagement,
        "engagement-2": other_engagement,
    }
    store = WorkspaceContextStore(tmp_path / "workspace-context.json")
    stage_updates: list[tuple[str, str | None]] = []
    service = WorkspaceContextService(
        store=store,
        get_project=projects.get,
        get_engagement=engagements.get,
        set_engagement_active_stage=lambda engagement_id, stage_id: (
            stage_updates.append((engagement_id, stage_id))
        ),
    )

    service.select("project-1", "engagement-1")
    selected = service.select_stage("vulnerability_research")
    assert selected.context.stage_id == "vulnerability_research"
    assert service.restore().context.stage_id == "vulnerability_research"

    # Leaving a stage clears the durable stage selection in both local context
    # and the Engagement record while retaining the workspace selection.
    left = service.select_stage(None)
    assert left.context == WorkspaceContext("project-1", "engagement-1")
    assert store.load() == WorkspaceContext("project-1", "engagement-1")
    assert stage_updates[-1] == ("engagement-1", None)
    assert service.restore().context.stage_id is None

    selected = service.select_stage("vulnerability_research")
    assert selected.context.stage_id == "vulnerability_research"

    same = service.select("project-1", "engagement-1")
    assert same.context.stage_id == "vulnerability_research"

    switched = service.select("project-1", "engagement-2")
    assert switched.context.stage_id is None


def test_context_service_recovers_selection_after_corrupt_context_file(tmp_path) -> None:
    project = SimpleNamespace(project_id="project-1")
    engagement = SimpleNamespace(
        engagement_id="engagement-1", project_id="project-1"
    )
    store = WorkspaceContextStore(tmp_path / "workspace-context.json")
    store.path.write_text("{invalid json", encoding="utf-8")
    service = WorkspaceContextService(
        store=store,
        get_project=lambda _project_id: project,
        get_engagement=lambda _engagement_id: engagement,
        set_engagement_active_stage=lambda _engagement_id, _stage_id: None,
    )

    selected = service.select("project-1", "engagement-1")

    assert selected.project is project
    assert selected.engagement is engagement
    assert selected.context.stage_id is None
    assert store.load() == WorkspaceContext("project-1", "engagement-1")


def test_context_service_rejects_stage_without_current_engagement(tmp_path) -> None:
    project = SimpleNamespace(project_id="project-1")
    store = WorkspaceContextStore(tmp_path / "workspace-context.json")
    service = WorkspaceContextService(
        store=store,
        get_project=lambda _project_id: project,
        get_engagement=lambda _engagement_id: None,
    )
    service.select("project-1")
    with pytest.raises(ValueError, match="Select an active Engagement"):
        service.select_stage("reporting")



def test_context_restore_prefers_database_stage_and_syncs_local_context(tmp_path) -> None:
    project = SimpleNamespace(project_id="project-1")
    engagement = SimpleNamespace(
        engagement_id="engagement-1",
        project_id="project-1",
        active_stage_id="reporting",
    )
    store = WorkspaceContextStore(tmp_path / "workspace-context.json")
    store.save(WorkspaceContext("project-1", "engagement-1", "external_reconnaissance"))
    service = WorkspaceContextService(
        store=store,
        get_project=lambda _project_id: project,
        get_engagement=lambda _engagement_id: engagement,
        set_engagement_active_stage=lambda _engagement_id, _stage_id: None,
    )

    restored = service.restore()

    assert restored.context.stage_id == "reporting"
    assert store.load().stage_id == "reporting"
