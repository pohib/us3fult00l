from __future__ import annotations

from types import SimpleNamespace

from vre.application.standalone import prepare_standalone_assessment_context


class _Context:
    def __init__(self, projects=None, engagements=None):
        self.projects = projects or {}
        self.engagements = engagements or {}

    def select(self, project_id, engagement_id):
        return SimpleNamespace(
            project=self.projects[project_id],
            engagement=self.engagements[engagement_id],
        )


def test_standalone_stage_prepares_minimal_context_with_conservative_defaults():
    context = _Context()
    created_projects = []
    created_engagements = []

    def create_project(name, description):
        item = SimpleNamespace(
            project_id="project-1", name=name, description=description, status="active"
        )
        context.projects[item.project_id] = item
        created_projects.append(item)
        return item

    def create_engagement(project_id, name, objective, **configuration):
        item = SimpleNamespace(
            engagement_id="engagement-1",
            project_id=project_id,
            name=name,
            objective=objective,
            status="active",
        )
        context.engagements[item.engagement_id] = item
        created_engagements.append((item, configuration))
        return item

    result = prepare_standalone_assessment_context(
        "external_reconnaissance",
        context_service=context,
        project_loader=lambda: [],
        project_creator=create_project,
        engagement_loader=lambda _project_id: [],
        engagement_creator=create_engagement,
    )

    assert result.created_project is True
    assert result.created_engagement is True
    assert result.project.name == "Standalone Assessments"
    assert result.engagement.name == "Standalone · External Reconnaissance"
    assert created_engagements[0][1] == {
        "assessment_profile": "black_box",
        "operating_mode": "manual",
        "scope_mode": "unscoped",
        "execution_impact_profile": "low_impact",
        "lifecycle_entry_point": "external_reconnaissance",
    }


def test_standalone_stage_reuses_active_context_without_creating_records():
    project = SimpleNamespace(
        project_id="project-1", name="Existing project", status="active"
    )
    engagement = SimpleNamespace(
        engagement_id="engagement-1", project_id="project-1", status="active"
    )
    result = prepare_standalone_assessment_context(
        "internal_reconnaissance",
        active_project=project,
        active_engagement=engagement,
        project_loader=lambda: [],
        project_creator=lambda *_args: (_ for _ in ()).throw(AssertionError()),
        engagement_loader=lambda _project_id: [],
        engagement_creator=lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError()
        ),
    )
    assert result.project is project
    assert result.engagement is engagement
    assert result.created_project is False
    assert result.created_engagement is False


def test_standalone_stage_rejects_unknown_stage():
    try:
        prepare_standalone_assessment_context("quick_recon")
    except ValueError as exc:
        assert "Unsupported standalone assessment stage" in str(exc)
    else:
        raise AssertionError("unknown stage should be rejected")
