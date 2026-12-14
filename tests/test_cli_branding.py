from __future__ import annotations

import re

from vre.cli.branding import render_banner


def test_banner_uses_custom_block_letter_wordmark() -> None:
    rendered = render_banner(color=False, unicode=True)
    logo = rendered.lstrip("\n").lstrip("\n").split("\n\n", 1)[0]

    assert "𝕬𝕻𝕿𝕿" in logo
    assert "╱╲" in logo
    assert "▼" in logo
    assert len(logo.splitlines()) == 5
    assert rendered.startswith("\n\n")
    assert "Automated Penetration Testing Toolkit" in rendered


def test_banner_has_ascii_fallback_for_legacy_terminal_encodings() -> None:
    rendered = render_banner(color=False, unicode=False)
    logo = rendered.split("\n\n", 1)[0]

    assert "/\\" in logo
    assert "▄" not in logo
    assert "Automated Penetration Testing Toolkit" in rendered


def test_banner_uses_red_truecolor_gradient_when_enabled() -> None:
    rendered = render_banner(color=True, unicode=True)

    assert "Automated Penetration Testing Toolkit" in rendered
    assert "\033[38;2;" in rendered
    assert "\033[38;2;92;0;18m" in rendered
    assert "\033[0m" in rendered
    colors = set(re.findall(r"\033\[38;2;(\d+;\d+;\d+)m", rendered))
    assert len(colors) > 10


def test_banner_plain_mode_has_no_ansi_sequences() -> None:
    rendered = render_banner(color=False)

    assert "APTT" in rendered
    assert "Automated Penetration Testing Toolkit" in rendered
    assert "\033[" not in rendered


def test_banner_preserves_logo_geometry_in_color_and_plain_modes() -> None:
    plain = render_banner(color=False, unicode=True).split("\n\n", 1)[0]
    colored = render_banner(color=True, unicode=True).split("\n\n", 1)[0]
    strip_ansi = re.compile(r"\033\[[0-9;]*m")
    assert strip_ansi.sub("", colored) == plain
