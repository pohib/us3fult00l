"""Persistent, non-secret preferences for the interactive workspace."""

from __future__ import annotations

import json
import os
from pathlib import Path

_SUPPORTED_LANGUAGES = {"en", "ru"}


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

    def load_language(self) -> str:
        if not self.path.exists():
            return "en"
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Cannot read APTT settings at {self.path}: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("schema_version") != 1:
            raise ValueError("Unsupported or malformed APTT settings file.")
        language = payload.get("language", "en")
        if not isinstance(language, str) or language not in _SUPPORTED_LANGUAGES:
            raise ValueError(f"Unsupported workspace language: {language}")
        return language

    def save_language(self, language: str) -> None:
        if not isinstance(language, str) or language not in _SUPPORTED_LANGUAGES:
            raise ValueError(f"Unsupported workspace language: {language}")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        try:
            temporary.write_text(
                json.dumps(
                    {"schema_version": 1, "language": language},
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
