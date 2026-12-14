from __future__ import annotations

import re

from vre.cli.branding import render_banner


def _logo(rendered: str) -> str:
    return rendered.strip("\\n").split("\\n\\n", 1)[0]


def test_banner_uses_hand_drawn_angular_wordmark() -> None:
    rendered = render_banner(color=False, unicode=True)
    logo = _logo(rendered)
    rows = logo.splitlines()

    assert len(rows) == 8
    assert "/\\\\          .-._.-." in rows[0]
    assert "| |___" in logo
    assert "|__" not in logo
    assert "𝕬" not in logo
    assert rendered.startswith("\\n\\n")
    assert "Automated Penetration Testing Toolkit" in rendered


def test_banner_ascii_fallback_keeps_the_same_readable_lettering() -> None:
    unicode_logo = _logo(render_banner(color=False, unicode=True))
    ascii_logo = _logo(render_banner(color=False, unicode=False))

    assert ascii_logo == unicode_logo
    assert "APTT" not in ascii_logo
    assert "Automated Penetration Testing Toolkit" in render_banner(color=False)


def test_banner_uses_red_truecolor_gradient_when_enabled() -> None:
    rendered = render_banner(color=True, unicode=True)

    assert "Automated Penetration Testing Toolkit" in rendered
    assert "\\033[38;2;" in rendered
    assert "\\033[38;2;92;0;18m" in rendered
    assert "\\033[0m" in rendered
    colors = set(re.findall(r"\\033\\[38;2;(\\d+;\\d+;\\d+)m", rendered))
    assert len(colors) > 10


def test_banner_plain_mode_has_no_ansi_sequences() -> None:
    rendered = render_banner(color=False)

    assert "| |___" in rendered
    assert "APTT" not in _logo(rendered)
    assert "\\033[" not in rendered
    assert "Automated Penetration Testing Toolkit" in rendered


def test_banner_preserves_logo_geometry_in_color_and_plain_modes() -> None:
    plain = _logo(render_banner(color=False, unicode=True))
    colored = _logo(render_banner(color=True, unicode=True))
    strip_ansi = re.compile(r"\\033\\[[0-9;]*m")
    assert strip_ansi.sub("", colored) == plain
