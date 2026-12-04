"""Declarative tool capabilities; this catalog does not execute external tools."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


ToolDomain = Literal[
    "api",
    "bluetooth",
    "cloud",
    "container",
    "database",
    "dependency",
    "firmware",
    "identity",
    "iot",
    "linux",
    "mobile",
    "network",
    "web",
    "wifi",
    "windows",
]
ToolAction = Literal[
    "active_scan",
    "authenticated_check",
    "cleanup",
    "diagnostic_validation",
    "exploit_execution",
    "low_impact_discovery",
    "passive_collection",
    "post_access",
]
ToolPlatform = Literal["kali", "linux", "macos", "windows"]
IntegrationLevel = Literal["catalog_only", "command_guidance", "import_only"]


class ToolCapability(BaseModel):
    """Machine-readable description of a tool's current APTT integration."""

    model_config = ConfigDict(frozen=True)

    tool_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{1,63}$")
    display_name: str
    domains: tuple[ToolDomain, ...]
    supported_platforms: tuple[ToolPlatform, ...]
    actions: tuple[ToolAction, ...]
    import_formats: tuple[str, ...] = ()
    output_formats: tuple[str, ...] = ()
    integration_level: IntegrationLevel = "catalog_only"
    execution_adapter: bool = False
    notes: str = ""


class ToolCapabilityRegistry:
    """In-memory registry for deterministic tool discovery and planner queries."""

    def __init__(self, capabilities: tuple[ToolCapability, ...] = ()) -> None:
        self._capabilities: dict[str, ToolCapability] = {}
        for capability in capabilities:
            self.register(capability)

    def register(
        self, capability: ToolCapability, *, replace: bool = False
    ) -> None:
        tool_id = capability.tool_id.casefold()
        if tool_id in self._capabilities and not replace:
            raise ValueError(f"Tool capability already registered: {tool_id}")
        self._capabilities[tool_id] = capability

    def get(self, tool_id: str) -> ToolCapability | None:
        capability = self._capabilities.get(tool_id.casefold())
        return capability.model_copy(deep=True) if capability is not None else None

    def list(
        self,
        domain: str | None = None,
        action: str | None = None,
        platform: str | None = None,
        import_format: str | None = None,
    ) -> list[ToolCapability]:
        normalized_domain = domain.casefold() if domain else None
        normalized_action = action.casefold() if action else None
        normalized_platform = platform.casefold() if platform else None
        normalized_format = import_format.casefold() if import_format else None
        matches = [
            capability
            for capability in self._capabilities.values()
            if (
                normalized_domain is None
                or normalized_domain in capability.domains
            )
            and (
                normalized_action is None
                or normalized_action in capability.actions
            )
            and (
                normalized_platform is None
                or normalized_platform in capability.supported_platforms
            )
            and (
                normalized_format is None
                or normalized_format in capability.import_formats
            )
        ]
        return [
            item.model_copy(deep=True)
            for item in sorted(matches, key=lambda value: value.display_name.casefold())
        ]

    def supports(self, tool_id: str, action: str) -> bool:
        capability = self._capabilities.get(tool_id.casefold())
        return capability is not None and action.casefold() in capability.actions

    def can_execute(self, tool_id: str, action: str) -> bool:
        """Return true only when an adapter is implemented for the requested action."""
        capability = self._capabilities.get(tool_id.casefold())
        return (
            capability is not None
            and capability.execution_adapter
            and action.casefold() in capability.actions
        )


BUILTIN_TOOL_CAPABILITIES = (
    ToolCapability(
        tool_id="nmap",
        display_name="Nmap",
        domains=("network", "linux", "windows"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("low_impact_discovery", "active_scan", "authenticated_check"),
        import_formats=("nmap_text", "nmap_xml", "nmap_grepable"),
        output_formats=("nmap_text", "nmap_xml", "nmap_grepable"),
        integration_level="command_guidance",
        notes=(
            "APTT can suggest bounded Nmap follow-up commands and import scan output; "
            "it does not launch Nmap."
        ),
    ),
    ToolCapability(
        tool_id="nuclei",
        display_name="Nuclei",
        domains=("web", "api", "network"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "diagnostic_validation"),
        import_formats=("nuclei_json", "nuclei_jsonl", "nuclei_text"),
        integration_level="import_only",
        notes="Nuclei output parsing is supported; scanner execution is not implemented.",
    ),
    ToolCapability(
        tool_id="owasp-zap",
        display_name="OWASP ZAP",
        domains=("web", "api"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "authenticated_check", "diagnostic_validation"),
        import_formats=("zap_xml",),
        integration_level="import_only",
        notes="ZAP XML import is supported; no ZAP adapter is launched by APTT.",
    ),
    ToolCapability(
        tool_id="nikto",
        display_name="Nikto",
        domains=("web",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "low_impact_discovery"),
        import_formats=("nikto_text",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="sqlmap",
        display_name="sqlmap",
        domains=("web", "api", "database"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "diagnostic_validation", "exploit_execution"),
        import_formats=("sqlmap_text",),
        integration_level="import_only",
        notes="Imported output can be analyzed; APTT does not execute sqlmap or its payloads.",
    ),
    ToolCapability(
        tool_id="whatweb",
        display_name="WhatWeb",
        domains=("web",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("whatweb_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="masscan",
        display_name="Masscan",
        domains=("network",),
        supported_platforms=("kali", "linux", "macos"),
        actions=("active_scan",),
        import_formats=("masscan_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="trivy",
        display_name="Trivy",
        domains=("container", "dependency", "cloud"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery", "active_scan"),
        import_formats=("trivy_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="nessus",
        display_name="Nessus",
        domains=("network", "linux", "windows"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "authenticated_check"),
        import_formats=("nessus_xml",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="openvas",
        display_name="Greenbone OpenVAS",
        domains=("network", "linux", "windows"),
        supported_platforms=("kali", "linux"),
        actions=("active_scan", "authenticated_check"),
        import_formats=("openvas_xml",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="burp-suite",
        display_name="Burp Suite",
        domains=("web", "api"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("active_scan", "authenticated_check", "diagnostic_validation"),
        import_formats=("burp_xml",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="grype",
        display_name="Grype",
        domains=("container", "dependency"),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("grype_json",),
        integration_level="import_only",
    ),
    ToolCapability(
        tool_id="osv-scanner",
        display_name="OSV-Scanner",
        domains=("dependency",),
        supported_platforms=("kali", "linux", "macos", "windows"),
        actions=("passive_collection", "low_impact_discovery"),
        import_formats=("osv_scanner_json",),
        integration_level="import_only",
    ),
)


def create_default_tool_registry() -> ToolCapabilityRegistry:
    """Return a fresh registry populated with built-in capability metadata."""
    return ToolCapabilityRegistry(BUILTIN_TOOL_CAPABILITIES)
