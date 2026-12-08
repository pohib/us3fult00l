"""Persistent, non-secret preferences for the interactive workspace."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

_SUPPORTED_LANGUAGES = {"en", "ru"}
_SUPPORTED_THEMES = {"auto", "dark", "light"}
_SUPPORTED_OUTPUT_STYLES = {"detailed", "compact"}
_DEFAULTS = {
    "schema_version": 1,
    "language": "en",
    "theme": "auto",
    "output_style": "detailed",
}


class WorkspacePreferencesStore:
    """Store presentation preferences independently from assessment context."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or self.default_path()

    @staticmethod
    def default_path() -> Path:
        override = os.environ.get("APTT_SETTINGS_FILE")
        if override:
            return Path(override).expanduser()
        if os.name == "nt":
            root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        else:
            root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        return root / "aptt" / "settings.json"

    def load_preferences(self) -> dict[str, str]:
        if not self.path.exists():
            return {
                "language": "en",
                "theme": "auto",
                "output_style": "detailed",
            }
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Cannot read APTT settings at {self.path}: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("schema_version") != 1:
            raise ValueError("Unsupported or malformed APTT settings file.")
        values = {
            "language": payload.get("language", "en"),
            "theme": payload.get("theme", "auto"),
            "output_style": payload.get("output_style", "detailed"),
        }
        if (
            not isinstance(values["language"], str)
            or values["language"] not in _SUPPORTED_LANGUAGES
        ):
            raise ValueError(f"Unsupported workspace language: {values['language']}")
        if not isinstance(values["theme"], str) or values["theme"] not in _SUPPORTED_THEMES:
            raise ValueError(f"Unsupported workspace theme: {values['theme']}")
        if (
            not isinstance(values["output_style"], str)
            or values["output_style"] not in _SUPPORTED_OUTPUT_STYLES
        ):
            raise ValueError(f"Unsupported output style: {values['output_style']}")
        return {key: str(value) for key, value in values.items()}

    def load_language(self) -> str:
        return self.load_preferences()["language"]

    def save_language(self, language: str) -> None:
        self.save_preferences(language=language)

    def save_preferences(
        self,
        *,
        language: str | None = None,
        theme: str | None = None,
        output_style: str | None = None,
    ) -> None:
        current = self.load_preferences()
        updated: dict[str, Any] = {
            **current,
            "language": current["language"] if language is None else language,
            "theme": current["theme"] if theme is None else theme,
            "output_style": (
                current["output_style"] if output_style is None else output_style
            ),
        }
        if (
            not isinstance(updated["language"], str)
            or updated["language"] not in _SUPPORTED_LANGUAGES
        ):
            raise ValueError(f"Unsupported workspace language: {updated['language']}")
        if not isinstance(updated["theme"], str) or updated["theme"] not in _SUPPORTED_THEMES:
            raise ValueError(f"Unsupported workspace theme: {updated['theme']}")
        if (
            not isinstance(updated["output_style"], str)
            or updated["output_style"] not in _SUPPORTED_OUTPUT_STYLES
        ):
            raise ValueError(f"Unsupported output style: {updated['output_style']}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        try:
            temporary.write_text(
                json.dumps(
                    {"schema_version": 1, **updated},
                    indent=2,
                    sort_keys=True,
                ) + "\n",
                encoding="utf-8",
            )
            if os.name != "nt":
                temporary.chmod(0o600)
            os.replace(temporary, self.path)
        finally:
            if temporary.exists():
                temporary.unlink()
