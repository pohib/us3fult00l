"""Shared APTT terminal identity and project information."""

from __future__ import annotations

import os
import sys
from importlib.metadata import PackageNotFoundError, version

PROJECT_NAME = "Automated Penetration Testing Toolkit"
PROJECT_TAGLINE = "Evidence-driven security assessment and orchestration"
FALLBACK_VERSION = "0.1.0"


def get_version() -> str:
    """Return the installed distribution version with a source-tree fallback."""
    try:
        return version("automated-penetration-testing-toolkit")
    except PackageNotFoundError:
        return FALLBACK_VERSION


def render_compact_header() -> str:
    """Return a compact, two-line identity block suitable for a TUI."""
    return (
        "A P T T  |  AUTOMATED PENETRATION TESTING TOOLKIT\n"
        "RECONNAISSANCE · VULNERABILITY RESEARCH · EVIDENCE · REPORTING"
        f"  |  v{get_version()} · POSTGRESQL"
    )


def render_banner(*, color: bool | None = None) -> str:
    """Render the CLI project banner without requiring a terminal UI library."""
    if color is None:
        color = (\n            bool(getattr(sys.stdout, "isatty", lambda: False)())\n            and "NO_COLOR" not in os.environ\n        )

    logo = (
        "    _    ____ _____ _____\n"
        "   / \\  |  _ \\_   _|_   _|\n"
        "  / _ \\ | |_) || |   | |\n"
        " / ___ \\|  __/ | |   | |\n"
        "/_/   \\_\\_|    |_|   |_|"
    )
    details = (
        f"{PROJECT_NAME}\n"
        f"{PROJECT_TAGLINE}\n"
        f"Version {get_version()}  |  CLI + TUI  |  PostgreSQL\n"
        "12-stage assessment lifecycle  |  Core Planner  |  Evidence-backed reporting"
    )
    if not color:
        return f"{logo}\n\n{details}"

    red = "\033[1;31m"
    muted = "\033[90m"
    reset = "\033[0m"
    return (
        f"{red}{logo}{reset}\n\n"
        f"{red}{PROJECT_NAME}{reset}\n"
        f"{muted}{PROJECT_TAGLINE}{reset}\n"
        f"{muted}Version {get_version()}  |  CLI + TUI  |  PostgreSQL{reset}\n"
        f"{muted}12-stage assessment lifecycle  |  Core Planner  |  Evidence-backed reporting{reset}"
    )
