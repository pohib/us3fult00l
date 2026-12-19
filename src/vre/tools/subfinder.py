"""Subfinder adapter for passive subdomain collection."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from vre.application.tool_profiles import ToolOptionProfileStore, validate_tool_additional_args
from vre.core.assets import normalize_asset_value
from vre.tools.adapter import (
    ProcessResult,
    ToolAvailability,
    ToolCommand,
    probe_tool_version,
)
from vre.tools.registry import ToolCapability, create_default_tool_registry


@dataclass(frozen=True)
class SubdomainObservation:
    hostname: str
    sources: tuple[str, ...]


class SubfinderAdapter:
    """Detect Subfinder, construct argv-only commands, and parse JSONL output."""

    def __init__(
        self, binary_name: str = "subfinder", *,
        profile_store: ToolOptionProfileStore | None = None,
    ) -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("subfinder")
        if capability is None:
            raise RuntimeError("Subfinder capability is missing from the built-in registry.")
        self._capability = capability
        self._profile_store = profile_store or ToolOptionProfileStore()

    @property
    def capability(self) -> ToolCapability:
        return self._capability

    async def detect(self) -> ToolAvailability:
        return await probe_tool_version(
            self.binary_name,
            tool_id=self.capability.tool_id,
            version_args=("-version",),
            version_pattern=r"(?i)subfinder\s+v?([0-9]+(?:\.[0-9]+){1,2})",
            minimum_version=(2, 0, 0),
        )

    @staticmethod
    def normalize_target(target: str) -> str:
        normalized = normalize_asset_value("domain", target)
        label_pattern = re.compile(
            r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
        )
        if any(not label_pattern.fullmatch(label) for label in normalized.split(".")):
            raise ValueError("Subfinder target must be a valid DNS domain.")
        return normalized

    def build_command(
        self,
        *,
        target: str,
        options: dict[str, object] | None = None,
        executable_path: str | None = None,
    ) -> ToolCommand:
        domain = self.normalize_target(target)
        resolved = self._profile_store.resolve_options(self._capability, options or {})
        args = ["-d", domain, "-silent", "-json"]
        for key, flag in (("all_sources", "-all"), ("recursive", "-recursive")):
            if resolved.get(key):
                args.append(flag)
        for key, flag in (("sources", "-s"), ("exclude_sources", "-es"),
                          ("timeout", "-timeout"), ("max_time", "-max-time"),
                          ("threads", "-t"), ("rate_limit", "-rl")):
            value = resolved.get(key)
            if value is not None:
                args.extend((flag, str(value)))
        additional = validate_tool_additional_args(
            "subfinder",
            str(resolved.get("additional_args", "[]")),
        )
        args.extend(additional)
        return ToolCommand(
            executable=executable_path or self.binary_name,
            args=tuple(args),
            target=domain,
        )

    def parse_output(
        self, process: ProcessResult, *, root_domain: str
    ) -> tuple[SubdomainObservation, ...]:
        root = self.normalize_target(root_domain)
        found: dict[str, set[str]] = {}
        text = process.stdout.decode("utf-8", errors="strict")
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid Subfinder JSONL at line {line_number}: {exc.msg}"
                ) from exc
            if not isinstance(item, dict):
                raise ValueError(f"Subfinder JSONL line {line_number} is not an object.")
            host = item.get("host")
            if not isinstance(host, str) or not host.strip():
                raise ValueError(f"Subfinder JSONL line {line_number} has no host.")
            hostname = self.normalize_target(host)
            if hostname != root and not hostname.endswith("." + root):
                continue
            source = item.get("source", "unknown")
            if isinstance(source, str):
                sources = (source,)
            elif isinstance(source, list) and all(isinstance(value, str) for value in source):
                sources = tuple(source)
            else:
                sources = ("unknown",)
            found.setdefault(hostname, set()).update(
                value.strip() for value in sources if value.strip()
            )
        return tuple(
            SubdomainObservation(hostname=host, sources=tuple(sorted(sources)))
            for host, sources in sorted(found.items())
        )
