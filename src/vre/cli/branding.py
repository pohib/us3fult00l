"""Shared APTT terminal identity and project information."""

from __future__ import annotations

import importlib.util
import io
import sys
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from types import ModuleType

from vre import __version__

TUI_WORDMARK = "APTT"
PROJECT_NAME = "Automated Penetration Testing Toolkit"
PROJECT_TAGLINE = "Evidence-driven security assessment and orchestration"
PROJECT_DETAILS = (
    f"{PROJECT_NAME}\n"
    f"{PROJECT_TAGLINE}\n"
    f"Version {__version__}  |  CLI + TUI  |  PostgreSQL\n"
    "Projects & Engagements  |  Scope & Asset Intelligence\n"
    "Network  |  Web/API  |  Source/SBOM  |  Docker/Kubernetes\n"
    "Core Planner  |  Tasks  |  Findings  |  Recommendations\n"
    "CVE/CWE Intelligence  |  PoC Engine  |  Attack Graph/Paths\n"
    "Evidence & Provenance  |  Coverage  |  Access Context  |  Cleanup\n"
    "Stealth Strategy  |  Knowledge Base  |  PostgreSQL  |  CLI/TUI/API"
)


def get_version() -> str:
    """Return the single package version used by CLI metadata and the banner."""
    return __version__


@lru_cache(maxsize=1)
def _load_banner_engine() -> ModuleType:
    """Load the user-provided banner animation from source or wheel assets."""
    source_asset = Path(__file__).resolve().parents[3] / "assets" / "banner" / "banner.py"
    if source_asset.is_file():
        asset_path = source_asset
    else:
        asset_path = Path(str(files("aptt").joinpath("assets", "banner", "banner.py")))

    spec = importlib.util.spec_from_file_location("aptt_banner_engine", asset_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load APTT banner asset: {asset_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def print_banner(*, stream=None, animated: bool = True, theme: str = "random") -> None:
    """Print the shared APTT banner, animating only in an interactive terminal."""
    target = stream or sys.stdout
    _load_banner_engine().print_banner(
        version=f"v{get_version()}",
        theme=theme,
        stream=target,
        animated=animated,
    )


def render_banner() -> str:
    """Render a static banner and project metadata for tests and noninteractive use."""
    output = io.StringIO()
    print_banner(stream=output, animated=False)
    return output.getvalue().rstrip() + "\n"
