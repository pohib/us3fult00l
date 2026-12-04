"""Resolve the packaged APTT application icon for Qt."""

from __future__ import annotations

from contextlib import ExitStack
from importlib.resources import as_file, files
from pathlib import Path


def resolve_application_icon(resources: ExitStack) -> str | None:
    """Return a filesystem path to the SVG, retaining extracted resources.

    Installed wheels include the SVG as an importlib resource. Editable/source
    checkouts use the canonical asset under assets/icons/app.
    """
    packaged_icon = files("aptt").joinpath("assets", "icons", "aptt.svg")
    if packaged_icon.is_file():
        return str(resources.enter_context(as_file(packaged_icon)))

    source_icon = (
        Path(__file__).resolve().parents[3]
        / "assets"
        / "icons"
        / "app"
        / "aptt.svg"
    )
    return str(source_icon) if source_icon.is_file() else None
