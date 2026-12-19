"""Persistent, validated per-tool option profiles shared by operator interfaces."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from vre.tools.registry import ToolCapability

_SCHEMA_VERSION = 2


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
            or payload.get("schema_version") not in {1, _SCHEMA_VERSION}
            or not isinstance(payload.get("profiles"), dict)
            or (
                payload.get("schema_version") == _SCHEMA_VERSION
                and not isinstance(payload.get("presets", {}), dict)
            )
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
                if valid and capability.tool_id == "nmap" and key == "scan_delay":
                    duration = re.fullmatch(r"([1-9][0-9]*)(ms|s|m|h)", value)
                    if duration is None:
                        valid = False
                    else:
                        amount, unit = int(duration.group(1)), duration.group(2)
                        seconds = amount / 1000 if unit == "ms" else amount * {
                            "s": 1, "m": 60, "h": 3600,
                        }[unit]
                        valid = seconds <= 365 * 24 * 60 * 60
                if valid and capability.tool_id == "nmap" and key == "additional_args":
                    try:
                        tokens = json.loads(value)
                    except json.JSONDecodeError:
                        tokens = None
                    forbidden = {
                        "--", "-iL", "-iR", "--exclude", "--excludefile",
                        "--resume", "--datadir", "--append-output",
                    }
                    valid = (
                        isinstance(tokens, list)
                        and len(tokens) <= 64
                        and sum(len(item) for item in tokens if isinstance(item, str)) <= 8192
                        and all(
                            isinstance(item, str)
                            and bool(item)
                            and len(item) <= 1024
                            and not any(char.isspace() or ord(char) == 127 for char in item)
                            and item not in forbidden
                            and not item.startswith(("-o", "--output"))
                            for item in tokens
                        )
                    )
                    if valid:
                        valid = all(
                            item.startswith("-")
                            or (index > 0 and tokens[index - 1].startswith("-")
                                and "=" not in tokens[index - 1])
                            for index, item in enumerate(tokens)
                        )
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

    def _load_named_presets(self) -> dict[str, dict[str, dict[str, Any]]]:
        if not self.path.exists():
            return {}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Cannot read APTT tool profiles at {self.path}: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("schema_version") not in {1, 2}:
            raise ValueError("Unsupported or malformed APTT tool profiles file.")
        raw = payload.get("presets", {})
        if not isinstance(raw, dict):
            raise ValueError("Malformed named tool presets.")
        result: dict[str, dict[str, dict[str, Any]]] = {}
        for tool_id, entries in raw.items():
            if not isinstance(tool_id, str) or not isinstance(entries, dict):
                raise ValueError("Malformed named tool preset entry.")
            result[tool_id] = {}
            for name, values in entries.items():
                if (
                    not isinstance(name, str)
                    or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}", name)
                    or not isinstance(values, dict)
                ):
                    raise ValueError("Malformed named tool preset.")
                result[tool_id][name] = dict(values)
        return result

    def get_profile(self, tool_id: str) -> dict[str, Any]:
        return dict(self._load().get(tool_id.casefold(), {}))

    def list_named_presets(
        self, tool_id: str | None = None
    ) -> dict[str, dict[str, Any]] | dict[str, dict[str, dict[str, Any]]]:
        presets = self._load_named_presets()
        if tool_id is not None:
            return {
                name: dict(values)
                for name, values in presets.get(tool_id.casefold(), {}).items()
            }
        return {
            key: {name: dict(values) for name, values in entries.items()}
            for key, entries in presets.items()
        }

    def save_named_preset(
        self, capability: ToolCapability, name: str, values: dict[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(name, str) or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}", name
        ):
            raise ValueError(
                "Preset name must be 1-48 characters: letters, digits, dot, underscore, or hyphen."
            )
        validated = self.validate(capability, values)
        presets = self._load_named_presets()
        presets.setdefault(capability.tool_id.casefold(), {})[name] = validated
        self._write(self._load(), presets)
        return dict(validated)

    def activate_named_preset(self, capability: ToolCapability, name: str) -> dict[str, Any]:
        presets = self._load_named_presets().get(capability.tool_id.casefold(), {})
        if name not in presets:
            raise ValueError(f"Unknown {capability.tool_id} preset: {name}.")
        return self.save_profile(capability, presets[name])

    def delete_named_preset(self, tool_id: str, name: str) -> bool:
        presets = self._load_named_presets()
        entries = presets.get(tool_id.casefold(), {})
        if name not in entries:
            return False
        del entries[name]
        if not entries:
            presets.pop(tool_id.casefold(), None)
        self._write(self._load(), presets)
        return True

    def list_profiles(self) -> dict[str, dict[str, Any]]:
        return {key: dict(value) for key, value in self._load().items()}

    def save_profile(
        self, capability: ToolCapability, values: dict[str, Any]
    ) -> dict[str, Any]:
        validated = self.validate(capability, values)
        profiles = self._load()
        profiles[capability.tool_id.casefold()] = validated
        self._write(profiles, self._load_named_presets())
        return dict(validated)

    def reset_profile(self, tool_id: str) -> bool:
        profiles = self._load()
        removed = profiles.pop(tool_id.casefold(), None) is not None
        if removed:
            if profiles or self._load_named_presets():
                self._write(profiles, self._load_named_presets())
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

    def _write(
        self,
        profiles: dict[str, dict[str, Any]],
        presets: dict[str, dict[str, dict[str, Any]]] | None = None,
    ) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        payload = {
            "schema_version": _SCHEMA_VERSION,
            "profiles": profiles,
            "presets": presets if presets is not None else self._load_named_presets(),
        }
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
