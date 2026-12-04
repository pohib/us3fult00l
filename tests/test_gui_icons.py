from contextlib import ExitStack
from pathlib import Path

from vre.gui.icons import resolve_application_icon


def test_application_icon_resolves_to_existing_svg() -> None:
    with ExitStack() as resources:
        icon_path = resolve_application_icon(resources)

    assert icon_path is not None
    icon = Path(icon_path)
    assert icon.is_file()
    assert icon.suffix == ".svg"
    assert "<svg" in icon.read_text(encoding="utf-8")[:1000]
