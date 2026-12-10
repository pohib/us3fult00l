"""Campaign lifecycle entry-point persistence regression tests."""

from vre.core.operating import LifecycleEntryPoint
from vre.storage import create_engagement, create_project, get_engagement


def test_engagement_persists_arbitrary_lifecycle_entry_point() -> None:
    project = create_project("Lifecycle entry-point project")
    engagement = create_engagement(
        project.project_id,
        "Start at vulnerability research",
        lifecycle_entry_point=LifecycleEntryPoint.VULNERABILITY_RESEARCH,
    )

    restored = get_engagement(engagement.engagement_id)

    assert engagement.lifecycle_entry_point == LifecycleEntryPoint.VULNERABILITY_RESEARCH
    assert restored is not None
    assert restored.lifecycle_entry_point == LifecycleEntryPoint.VULNERABILITY_RESEARCH


def test_engagement_defaults_to_external_reconnaissance() -> None:
    project = create_project("Lifecycle default project")
    engagement = create_engagement(project.project_id, "Default entry point")

    assert engagement.lifecycle_entry_point == LifecycleEntryPoint.EXTERNAL_RECONNAISSANCE
