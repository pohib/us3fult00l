from __future__ import annotations

import asyncio

import pytest

from vre.tools.adapter import ToolAvailability
from vre.tools.integrations import ToolAdapterRegistry, create_default_adapter_registry
from vre.tools.registry import (
    EXECUTABLE_WORKER_TOOL_IDS,
    ToolCapability,
    ToolCapabilityRegistry,
)


def test_default_adapter_registry_exposes_only_implemented_adapters() -> None:
    registry = create_default_adapter_registry()

    assert registry.supports("NMAP")
    assert registry.supports("Subfinder")
    assert registry.supports("HTTPX")
    assert registry.supports("dnsx")
    assert registry.supports("nuclei")
    assert registry.get("nmap") is not None
    assert registry.get("subfinder") is not None
    assert registry.get("httpx") is not None
    assert registry.get("dnsx") is not None
    assert registry.get("nuclei") is not None
    assert {item.capability.tool_id for item in registry.list()} == set(
        EXECUTABLE_WORKER_TOOL_IDS
    )


def test_catalog_tool_without_adapter_reports_non_executable_status() -> None:
    status = asyncio.run(create_default_adapter_registry().detect("nikto"))

    assert status.tool_id == "nikto"
    assert status.available is False
    assert "No executable APTT adapter" in status.reason


def test_unknown_tool_status_is_rejected() -> None:
    with pytest.raises(KeyError, match="Unknown APTT tool"):
        asyncio.run(create_default_adapter_registry().detect("not-registered"))


def test_adapter_must_match_declared_catalog_capability() -> None:
    adapter = create_default_adapter_registry().get("nmap")
    assert adapter is not None

    wrong_catalog = ToolCapabilityRegistry(
        (
            ToolCapability(
                tool_id="nmap",
                display_name="Different Nmap",
                domains=("network",),
                supported_platforms=("kali",),
                actions=("low_impact_discovery",),
                execution_adapter=True,
            ),
        )
    )
    with pytest.raises(ValueError, match="does not match the catalog"):
        ToolAdapterRegistry(wrong_catalog, (adapter,))


def test_adapter_registry_probes_only_concrete_adapters(monkeypatch) -> None:
    registry = create_default_adapter_registry()
    expected = ["dnsx", "httpx", "nmap", "nuclei", "subfinder"]
    calls = []

    for tool_id in expected:
        adapter = registry.get(tool_id)
        assert adapter is not None

        async def detect(current_tool_id=tool_id):
            calls.append(current_tool_id)
            return ToolAvailability(
                tool_id=current_tool_id,
                available=False,
                reason="not installed",
            )

        monkeypatch.setattr(adapter, "detect", detect)

    results = asyncio.run(registry.detect_all())

    assert calls == expected
    assert [item.tool_id for item in results] == expected
