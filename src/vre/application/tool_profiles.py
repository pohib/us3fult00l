"""Persistent, validated per-tool option profiles shared by operator interfaces."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from vre.tools.nmap_argv import (
    MAX_NMAP_DURATION_MS,
    nmap_duration_milliseconds,
    validate_nmap_additional_args,
)
from vre.tools.registry import ToolCapability

_SCHEMA_VERSION = 2

BUILTIN_TOOL_PRESETS: dict[str, dict[str, dict[str, Any]]] = {
    "nmap": {
        name: {"profile": name}
        for name in (
            "quick_tcp", "top_tcp", "syn_tcp", "full_tcp", "os_detection",
            "nse", "top_udp", "common_udp", "tcp_udp",
        )
    },
    "subfinder": {
        "passive-default": {},
        "all-sources": {"all_sources": True},
        "recursive-passive": {"recursive": True},
        "wide-passive": {
            "all_sources": True, "recursive": True, "max_time": 30, "threads": 25,
        },
    },
    "dnsx": {
        "all-records": {},
        "address-only": {
            "a_records": True, "aaaa_records": True, "cname_records": False,
            "mx_records": False, "ns_records": False, "txt_records": False,
            "srv_records": False, "soa_records": False, "caa_records": False,
        },
        "mail-dns": {
            "a_records": False, "aaaa_records": False, "cname_records": False,
            "mx_records": True, "ns_records": True, "txt_records": True,
            "srv_records": True, "soa_records": True, "caa_records": True,
        },
    },
    "httpx": {
        "origin-fingerprint": {},
        "head-metadata": {
            "method": "HEAD", "title": False, "content_type": False,
        },
    },
    "nuclei": {
        "all-severity": {"severity": "info,low,medium,high,critical"},
        "medium-plus": {"severity": "medium,high,critical"},
        "high-confidence": {"severity": "high,critical"},
    },
}

_ADDITIONAL_ARG_BLOCKLIST = {
    "subfinder": {
        "-d", "--domain", "-dL", "--list", "-o", "--output",
        "-oJ", "-oI", "-json", "-silent",
    },
    "httpx": {
        "-u", "--url", "-l", "-list", "--list", "-json", "-jsonl",
        "-o", "-output", "--output", "-no-stdin", "-fr",
        "-follow-redirects", "--follow-redirects", "-r", "--request",
    },
    "dnsx": {
        "-l", "--list", "-d", "--domain", "-w", "--wordlist",
        "-o", "--output", "-json", "-silent", "-axfr", "-resp-only",
    },
    "nuclei": {
        "-u", "--target", "-target", "-l", "--list", "-json", "-jsonl",
        "-o", "--output", "-disable-redirects", "-dr",
    },
}


def validate_tool_additional_args(tool_id: str, value: str) -> tuple[str, ...]:
    """Validate extra argv tokens without permitting target/output or shell injection."""
    try:
        tokens = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("additional_args must be a JSON string array.") from exc
    if not isinstance(tokens, list) or len(tokens) > 64:
        raise ValueError("additional_args must contain at most 64 argv tokens.")
    blocked = _ADDITIONAL_ARG_BLOCKLIST.get(tool_id.casefold(), set())
    result: list[str] = []
    previous_was_flag = False
    for token in tokens:
        if (
            not isinstance(token, str)
            or not token
            or len(token) > 1024
            or any(char in token for char in "\\r\\n\\x00")
        ):
            raise ValueError("additional_args entries must be non-empty safe strings.")
        if token.startswith("-"):
            flag = token.split("=", 1)[0].casefold()
            if flag == "--" or flag in blocked:
                raise ValueError(
                    f"additional_args cannot override APTT-managed {tool_id} argument {flag}."
                )
            previous_was_flag = True
        else:
            if not previous_was_flag:
                raise ValueError(
                    "additional_args values must follow an explicit option token; "
                    "positional targets are not allowed."
                )
            previous_was_flag = False
        result.append(token)
    return tuple(result)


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
                if (
                    valid
                    and capability.tool_id == "nmap"
                    and key in {"host_timeout", "scan_delay"}
                ):
                    milliseconds = nmap_duration_milliseconds(value)
                    valid = (
                        milliseconds is not None
                        and milliseconds <= MAX_NMAP_DURATION_MS
                    )
                if valid and capability.tool_id == "nmap" and key == "additional_args":
                    try:
                        validate_nmap_additional_args(value)
                    except ValueError as exc:
                        raise ValueError(
                            f"Invalid value for additional_args: {exc}"
                        ) from exc
                elif valid and key == "additional_args":
                    try:
                        validate_tool_additional_args(capability.tool_id, value)
                    except ValueError as exc:
                        raise ValueError(
                            f"Invalid value for additional_args: {exc}"
                        ) from exc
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
            normalized = tool_id.casefold()
            combined = {
                name: dict(values)
                for name, values in BUILTIN_TOOL_PRESETS.get(normalized, {}).items()
            }
            combined.update({
                name: dict(values)
                for name, values in presets.get(normalized, {}).items()
            })
            return combined
        combined = {
            key: {name: dict(values) for name, values in entries.items()}
            for key, entries in BUILTIN_TOOL_PRESETS.items()
        }
        for key, entries in presets.items():
            combined.setdefault(key, {}).update({
                name: dict(values) for name, values in entries.items()
            })
        return combined

    def save_named_preset(
        self, capability: ToolCapability, name: str, values: dict[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(name, str) or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}", name
        ):
            raise ValueError(
                "Preset name must be 1-48 characters: letters, digits, dot, underscore, or hyphen."
            )
        if name in BUILTIN_TOOL_PRESETS.get(capability.tool_id.casefold(), {}):
            raise ValueError(f"Preset name is reserved by a built-in {capability.tool_id} preset.")
        validated = self.validate(capability, values)
        presets = self._load_named_presets()
        presets.setdefault(capability.tool_id.casefold(), {})[name] = validated
        self._write(self._load(), presets)
        return dict(validated)

    def activate_named_preset(self, capability: ToolCapability, name: str) -> dict[str, Any]:
        tool_id = capability.tool_id.casefold()
        builtins = BUILTIN_TOOL_PRESETS.get(tool_id, {})
        if name in builtins:
            return self.save_profile(capability, builtins[name])
        presets = self._load_named_presets().get(tool_id, {})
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
