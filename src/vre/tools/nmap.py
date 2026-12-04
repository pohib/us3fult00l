"""Nmap adapter: local detection and validated command construction only."""
from __future__ import annotations

import ipaddress
import re

from vre.tools.adapter import ToolAvailability, ToolCommand, probe_tool_version
from vre.tools.registry import ToolCapability, create_default_tool_registry


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class NmapAdapter:
    """Build a bounded TCP discovery command; execution remains scope-gated."""

    def __init__(self, binary_name: str = "nmap") -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("nmap")
        if capability is None:
            raise RuntimeError("Nmap capability is missing from the built-in registry.")
        self._capability = capability

    @property
    def capability(self) -> ToolCapability:
        return self._capability

    async def detect(self) -> ToolAvailability:
        return await probe_tool_version(
            self.binary_name,
            tool_id=self.capability.tool_id,
            version_args=("--version",),
            version_pattern=r"Nmap version\\s+([0-9.]+)",
        )

    @staticmethod
    def _validate_target(target: str) -> str:
        value = target.strip()
        if (
            not value
            or len(value) > 253
            or any(char in value for char in "\\r\\n\\x00,;")
            or "%" in value
        ):
            raise ValueError("Target must be one IP address, CIDR, or DNS hostname.")
        if "/" in value:
            try:
                return str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                raise ValueError(
                    "Target must be one IP address, CIDR, or DNS hostname."
                ) from None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            ascii_value = value.rstrip(".").encode("idna").decode("ascii").lower()
            labels = ascii_value.split(".")
            if not labels or any(not _HOST_LABEL.fullmatch(label) for label in labels):
                raise ValueError(
                    "Target must be one IP address, CIDR, or DNS hostname."
                ) from None
            return ascii_value

    def build_command(
        self, *, target: str, options: dict[str, str]
    ) -> ToolCommand:
        profile = options.get("profile", "quick_tcp")
        if profile != "quick_tcp":
            raise ValueError("Only the bounded quick_tcp profile is currently supported.")
        normalized_target = self._validate_target(target)
        return ToolCommand(
            executable=self.binary_name,
            args=(
                "-sT",
                "-T2",
                "-F",
                "-oX",
                "-",
                "--reason",
                normalized_target,
            ),
        )
