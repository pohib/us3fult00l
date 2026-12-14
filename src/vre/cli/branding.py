"""Shared APTT terminal identity and project information."""

from __future__ import annotations

import os
import sys
from importlib.metadata import PackageNotFoundError, version

PROJECT_NAME = "Automated Penetration Testing Toolkit"
PROJECT_TAGLINE = "Evidence-driven security assessment and orchestration"
FALLBACK_VERSION = "0.1.0"
TUI_WORDMARK = "APTT"
_RESET = "\033[0m"

# Hand-drawn terminal lettering: angular A/P/T/T strokes with a restrained thorn
# crest and tapered terminals. Keep it plain ASCII for reliable terminal rendering.
_LOGO_UNICODE = (
    "       /\\          .-._.-.          .-._.-.          .-._.-.\n"
    "      /  \\         |  ___|          |  ___|          |  ___|\n"
    "     / /\\ \\        | |              | |              | |\n"
    "    / /  \\ \\       | |___           | |___           | |___\n"
    "   / /____\\ \\      |  ___|          |  ___|          |  ___|\n"
    "  /_/      \\_\\     | |              | |              | |\n"
    "  | |      | |       |_|              |_|              |_|\n"
    "  |_|      |_|        \\              \\              \\"
)
_LOGO_ASCII = _LOGO_UNICODE


def get_version() -> str:
    """Return the installed distribution version with a source-tree fallback."""
    try:
        return version("automated-penetration-testing-toolkit")
    except PackageNotFoundError:
        return FALLBACK_VERSION


def _supports_color() -> bool:
    """Avoid ANSI styling in redirected output and explicitly plain terminals."""
    return (
        bool(getattr(sys.stdout, "isatty", lambda: False)())
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "").lower() != "dumb"
    )


def _supports_unicode() -> bool:
    """Check whether stdout can encode the custom block-letter wordmark."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        _LOGO_UNICODE.encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return False
    return True


def _gradient_logo(logo: str) -> str:
    """Apply a left-to-right crimson-to-scarlet truecolor gradient."""
    visible = [index for index, char in enumerate(logo) if not char.isspace()]
    if not visible:
        return logo

    start = (92, 0, 18)
    end = (255, 54, 72)
    positions = {index: offset for offset, index in enumerate(visible)}
    output: list[str] = []
    active_color: tuple[int, int, int] | None = None

    for index, char in enumerate(logo):
        if char.isspace():
            output.append(char)
            continue
        ratio = positions[index] / max(1, len(visible) - 1)
        rgb = tuple(
            round(a + (b - a) * ratio)
            for a, b in zip(start, end, strict=True)
        )
        color = (rgb[0], rgb[1], rgb[2])
        if color != active_color:
            output.append(f"\033[38;2;{color[0]};{color[1]};{color[2]}m")
            active_color = color
        output.append(char)

    output.append(_RESET)
    return "".join(output)


def render_banner(
    *,
    color: bool | None = None,
    unicode: bool | None = None,
) -> str:
    """Render the APTT identity with a custom wordmark and Red Team gradient."""
    if color is None:
        color = _supports_color()
    if unicode is None:
        unicode = _supports_unicode()

    logo = _LOGO_UNICODE if unicode else _LOGO_ASCII
    details = (
        f"{PROJECT_NAME}\n"
        f"{PROJECT_TAGLINE}\n"
        f"Version {get_version()}  |  CLI + TUI  |  PostgreSQL\n"
        "12-stage assessment lifecycle  |  Core Planner  |  Evidence-backed reporting"
    )
    if not color:
        return f"\n\n{logo}\n\n{details}"

    crimson = "\033[38;2;190;24;48m"
    muted = "\033[38;2;145;125;130m"
    bright = "\033[1;38;2;245;65;78m"
    return (
        f"\n\n{_gradient_logo(logo)}\n\n"
        f"{bright}{PROJECT_NAME}{_RESET}\n"
        f"{muted}{PROJECT_TAGLINE}{_RESET}\n"
        f"{crimson}Version {get_version()}  |  CLI + TUI  |  PostgreSQL{_RESET}\n"
        f"{muted}12-stage assessment lifecycle  |  Core Planner  |  "
        f"Evidence-backed reporting{_RESET}"
    )
