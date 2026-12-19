"""Runtime adapter registry for executable tool integrations.

The capability catalog describes what APTT knows about. This registry contains
only concrete adapters that APTT can currently invoke; catalog entries never
become executable merely because their external binaries are installed.
"""
from __future__ import annotations

from collections.abc import Iterable

from vre.application.tool_profiles import ToolOptionProfileStore
from vre.tools.adapter import ToolAdapter, ToolAvailability
from vre.tools.dnsx import DnsxAdapter
from vre.tools.httpx import HttpxAdapter
from vre.tools.nmap import NmapAdapter
from vre.tools.nuclei import NucleiAdapter
from vre.tools.registry import ToolCapabilityRegistry, create_default_tool_registry
from vre.tools.subfinder import SubfinderAdapter


class ToolAdapterRegistry:
    """Validate and expose concrete adapters against the capability catalog."""

    def __init__(
        self,
        capabilities: ToolCapabilityRegistry,
        adapters: Iterable[ToolAdapter] = (),
    ) -> None:
        self._capabilities = capabilities
        self._adapters: dict[str, ToolAdapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: ToolAdapter, *, replace: bool = False) -> None:
        capability = adapter.capability
        tool_id = capability.tool_id.casefold()
        if tool_id in self._adapters and not replace:
            raise ValueError(f"Tool adapter already registered: {tool_id}")
        declared = self._capabilities.get(tool_id)
        if declared is None:
            raise ValueError(f"Tool adapter has no declared capability: {tool_id}")
        if declared.model_dump(mode="json") != capability.model_dump(mode="json"):
            raise ValueError(
                f"Tool adapter capability does not match the catalog entry: {tool_id}"
            )
        if not declared.execution_adapter:
            raise ValueError(
                f"Tool catalog does not declare an execution adapter: {tool_id}"
            )
        self._adapters[tool_id] = adapter

    def get(self, tool_id: str) -> ToolAdapter | None:
        return self._adapters.get(tool_id.casefold())

    def list(self) -> list[ToolAdapter]:
        return [
            self._adapters[key]
            for key in sorted(self._adapters)
        ]

    def supports(self, tool_id: str) -> bool:
        return tool_id.casefold() in self._adapters

    async def detect(self, tool_id: str) -> ToolAvailability:
        adapter = self.get(tool_id)
        if adapter is None:
            capability = self._capabilities.get(tool_id)
            if capability is None:
                raise KeyError(f"Unknown APTT tool: {tool_id}")
            return ToolAvailability(
                tool_id=capability.tool_id,
                available=False,
                reason="No executable APTT adapter is implemented for this tool.",
            )
        return await adapter.detect()

    async def detect_all(self) -> list[ToolAvailability]:
        """Probe implemented adapters only; never execute assessment commands."""
        results = []
        for adapter in self.list():
            results.append(await adapter.detect())
        return results


def create_default_adapter_registry(
    capabilities: ToolCapabilityRegistry | None = None,
    *,
    profile_store: ToolOptionProfileStore | None = None,
) -> ToolAdapterRegistry:
    """Return concrete runtime adapters supported by this APTT build."""
    catalog = capabilities or create_default_tool_registry()
    return ToolAdapterRegistry(
        catalog,
        (
            NmapAdapter(profile_store=profile_store),
            SubfinderAdapter(profile_store=profile_store),
            HttpxAdapter(profile_store=profile_store),
            DnsxAdapter(profile_store=profile_store),
            NucleiAdapter(profile_store=profile_store),
        ),
    )
