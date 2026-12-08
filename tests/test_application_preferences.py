from __future__ import annotations

import json

import pytest

from vre.application.preferences import WorkspacePreferencesStore


def test_preferences_round_trip_and_preserve_existing_fields(tmp_path) -> None:
    store = WorkspacePreferencesStore(tmp_path / "settings.json")
    assert store.load_preferences() == {
        "language": "en", "theme": "auto", "output_style": "detailed"
    }
    store.save_language("ru")
    store.save_preferences(theme="light", output_style="compact")
    assert store.load_preferences() == {
        "language": "ru", "theme": "light", "output_style": "compact"
    }
    payload = json.loads(store.path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("language", []),
        ("theme", {}),
        ("output_style", "ultra"),
    ],
)
def test_preferences_reject_invalid_types(tmp_path, field, value) -> None:
    store = WorkspacePreferencesStore(tmp_path / "settings.json")
    with pytest.raises(ValueError):
        store.save_preferences(**{field: value})
