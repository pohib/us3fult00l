"""Persistent, validated per-tool option profiles shared by operator interfaces."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from vre.tools.registry import ToolCapability

_SCHEMA_VERSION = 1


class ToolOptionProfileStore:
    """Store non-secret native tool options outside assessment records.

    Profiles contain configuration only. Scope decisions, impact limits, approvals,
    and execution authorization are always evaluated independently at run time.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or self.default_path()

    @staticmethod
    def default_path() -> Path:
        override = os.environ.get("APTT_TOOL_PROFILES_FILE")
        if override:
            return Path(override).expanduser()
        if os.name == "nt":
            root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        else:
            root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        return root / "aptt" / "tool-profiles.json"

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Cannot read APTT tool profiles at {self.path}: {exc}") from exc
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != _SCHEMA_VERSION
            or not isinstance(payload.get("profiles"), dict)
        ):
            raise ValueError("Unsupported or malformed APTT tool profiles file.")
        profiles: dict[str, dict[str, Any]] = {}
        for tool_id, values in payload["profiles"].items():
            if (
                not isinstance(tool_id, str)
                or not tool_id
                or not isinstance(values, dict)
                or any(not isinstance(key, str) for key in values)
            ):
                raise ValueError("Malformed tool profile entry.")
            profiles[tool_id] = dict(values)
        return profiles

    @staticmethod
    def validate(
        capability: ToolCapability, values: dict[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(values, dict):
            raise ValueError("Tool profile options must be a JSON object.")
        options = {item.key: item for item in capability.options}
        unknown = sorted(set(values) - set(options))
        if unknown:
            raise ValueError(
                f"Unsupported {capability.tool_id} option(s): {', '.join(unknown)}."
            )
        validated: dict[str, Any] = {}
        for key, value in values.items():
            option = options[key]
            if value is None:
                continue
            if option.value_type == "boolean":
                valid = type(value) is bool
            elif option.value_type == "integer":
                valid = type(value) is int
                if valid and option.minimum is not None:
                    valid = value >= option.minimum
                if valid and option.maximum is not None:
                    valid = value <= option.maximum
            elif option.value_type == "enum":
                valid = isinstance(value, str) and value in option.choices
            else:
                valid = isinstance(value, str)
                if valid and option.pattern is not None:
                    valid = re.fullmatch(option.pattern, value) is not None
                if valid and capability.tool_id == "nmap" and key == "host_timeout":
                    duration = re.fullmatch(r"([1-9][0-9]*)(ms|s|m|h)", value)
                    if duration is None:
                        valid = False
                    else:
                        amount, unit = int(duration.group(1)), duration.group(2)
                        seconds = amount / 1000 if unit == "ms" else amount * {
                            "s": 1, "m": 60, "h": 3600,
                        }[unit]
                        valid = seconds <= 365 * 24 * 60 * 60
            if not valid and option.value_type == "integer" and isinstance(value, str):
                # CLI input is textual; normalize bounded integer values before
                # validating and persisting the schema-backed profile.
                if value.isascii() and value.isdecimal():
                    value = int(value)
                    valid = (
                        (option.minimum is None or value >= option.minimum)
                        and (option.maximum is None or value <= option.maximum)
                    )
            if not valid:
                if capability.tool_id == "nmap" and key == "scripts":
                    raise ValueError(
                        "NSE scripts must be comma-separated Nmap categories "
                        "or script names."
                    )
                expected = option.value_type
                if option.choices:
                    expected += f" ({', '.join(option.choices)})"
                elif option.minimum is not None or option.maximum is not None:
                    expected += (
                        f" in range {option.minimum if option.minimum is not None else '−∞'}"
                        f"..{option.maximum if option.maximum is not None else '∞'}"
                    )
                raise ValueError(f"Invalid value for {key}: expected {expected}.")
            validated[key] = value

        for key, option in options.items():
            if option.required and key not in validated:
                raise ValueError(f"Required tool option is missing: {key}.")
            if not validated.get(key):
                continue
            for conflict in option.conflicts:
                if validated.get(conflict):
                    if capability.tool_id == "nmap" and {
                        key, conflict
                    } == {"default_scripts", "scripts"}:
                        raise ValueError(
                            "Conflicting nmap options: Nmap -sC conflicts with "
                            "a custom --script selector."
                        )
                    raise ValueError(
                        f"Conflicting {capability.tool_id} options: {key} and {conflict}."
                    )
        return validated

    def get_profile(self, tool_id: str) -> dict[str, Any]:
        return dict(self._load().get(tool_id.casefold(), {}))

    def list_profiles(self) -> dict[str, dict[str, Any]]:
        return {key: dict(value) for key, value in self._load().items()}

    def save_profile(
        self, capability: ToolCapability, values: dict[str, Any]
    ) -> dict[str, Any]:
        validated = self.validate(capability, values)
        profiles = self._load()
        profiles[capability.tool_id.casefold()] = validated
        self._write(profiles)
        return dict(validated)

    def reset_profile(self, tool_id: str) -> bool:
        profiles = self._load()
        removed = profiles.pop(tool_id.casefold(), None) is not None
        if removed:
            if profiles:
                self._write(profiles)
            else:
                self.path.unlink(missing_ok=True)
        return removed

    def resolve_options(
        self,
        capability: ToolCapability,
        overrides: dict[str, Any],
    ) -> dict[str, Any]:
        """Merge saved values with explicit per-run overrides.

        None means "use the saved profile" for schema-backed options. Runtime
        fields outside the schema (target resolution, scan profile, protocols)
        pass through unchanged and are not persisted.
        """
        schema_keys = {item.key for item in capability.options}
        saved = self.get_profile(capability.tool_id)
        explicit = {
            key: value
            for key, value in overrides.items()
            if key in schema_keys and value is not None
        }
        merged = self.validate(capability, {**saved, **explicit})
        resolved = {
            key: value
            for key, value in overrides.items()
            if key not in schema_keys or value is not None
        }
        resolved.update(merged)
        return resolved

    def _write(self, profiles: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        payload = {"schema_version": _SCHEMA_VERSION, "profiles": profiles}
        try:
            temporary.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            if os.name != "nt":
                temporary.chmod(0o600)
            os.replace(temporary, self.path)
        finally:
            if temporary.exists():
                temporary.unlink()
