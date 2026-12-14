from __future__ import annotations

import io
import random
import re
import tomllib
from pathlib import Path

from vre import __version__
from vre.cli.branding import (
    PROJECT_DETAILS,
    PROJECT_NAME,
    _load_banner_engine,
    get_version,
    render_banner,
)


def test_banner_uses_repository_art_and_current_package_version() -> None:
    rendered = render_banner()

    assert PROJECT_NAME.upper() in rendered
    assert "OFFENSIVE CORE" in rendered
    assert "DISCOVERY" in rendered
    assert "PROJECTS" in rendered
    assert "WEB/API" in rendered
    assert "ATTACK GRAPH" in rendered
    assert "COVERAGE" in rendered
    assert "PoC ENGINE" in rendered
    assert "ACCESS CONTEXT" in rendered
    assert "KNOWLEDGE BASE" in rendered
    assert "RECOMMENDATIONS" in rendered
    assert f"v{__version__}" in rendered
    assert "v1.0.0" not in rendered
    assert get_version() == __version__
    assert "EVIDENCE-DRIVEN SECURITY ASSESSMENT" in rendered
    assert "CLI + TUI" in rendered
    assert "POSTGRESQL" in rendered


def test_banner_engine_loads_the_user_supplied_asset() -> None:
    engine = _load_banner_engine()

    assert engine.__file__.endswith("assets/banner/banner.py")
    assert Path(engine.__file__).with_name("banner.ans").is_file()
    assert engine.DECRYPTION_FRAME_HOLD > 1
    assert engine.pick("random") in engine.THEMES


def test_animation_omits_targeting_and_impact_sequences(monkeypatch) -> None:
    engine = _load_banner_engine()
    monkeypatch.setattr(engine.time, "sleep", lambda _delay: None)
    random_state = random.getstate()
    output = io.StringIO()
    try:
        random.seed(7)
        engine.animate(f"v{__version__}", output, "crimson")
    finally:
        random.setstate(random_state)

    rendered = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", output.getvalue())
    assert "DECRYPTING" in rendered
    assert "EDGE HIGHLIGHT" in rendered
    assert "TARGETING" not in rendered
    assert "IMPACT" not in rendered
    assert "TARGET LOCKED" not in rendered
    assert "ACCESS GRANTED" not in rendered
    assert "●" not in rendered
    assert "⌖" not in rendered


def test_project_distribution_and_runtime_versions_stay_in_sync() -> None:
    project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))

    assert project["project"]["version"] == __version__
    assert f"Version {__version__}" in PROJECT_DETAILS
