from contextlib import ExitStack
from pathlib import Path

from vre.gui.icons import resolve_application_icon, resolve_ui_icon


def test_application_icon_resolves_to_existing_svg() -> None:
    with ExitStack() as resources:
        icon_path = resolve_application_icon(resources)

    assert icon_path is not None
    icon = Path(icon_path)
    assert icon.is_file()
    assert icon.suffix == ".svg"
    assert "<svg" in icon.read_text(encoding="utf-8")[:1000]


def test_all_navigation_icons_resolve_from_source_checkout() -> None:
    names = (
        "dashboard", "projects", "engagements", "scope", "scope_decisions",
        "evidence", "assets", "findings", "recommendations", "tasks",
        "reports", "timeline", "tools", "core_planner",
    )
    with ExitStack() as resources:
        paths = [resolve_ui_icon(name, resources) for name in names]

    assert all(paths)
    assert all(Path(path).is_file() for path in paths if path is not None)


def test_ui_icon_resolver_rejects_path_traversal() -> None:
    with ExitStack() as resources:
        assert resolve_ui_icon("../aptt", resources) is None
