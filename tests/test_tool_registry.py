from __future__ import annotations

import pytest

from vre.tools.registry import (
    ToolCapability,
    ToolCapabilityRegistry,
    create_default_tool_registry,
)


def test_builtin_registry_describes_imports_without_claiming_execution() -> None:
    registry = create_default_tool_registry()

    nmap = registry.get("NMAP")

    assert nmap is not None
    assert nmap.integration_level == "command_guidance"
    assert nmap.execution_adapter is False
    assert registry.supports("nmap", "low_impact_discovery")
    assert not registry.can_execute("nmap", "active_scan")
    assert not registry.supports("nmap", "persistence")


def test_registry_filters_by_domain_and_action() -> None:
    registry = create_default_tool_registry()

    web_scanners = registry.list(domain="WEB", action="active_scan")
    dependency_tools = registry.list(domain="dependency")
    kali_tools = registry.list(platform="KALI", import_format="nmap_xml")

    web_ids = {item.tool_id for item in web_scanners}
    dependency_ids = {item.tool_id for item in dependency_tools}

    assert {"nuclei", "owasp-zap", "nikto", "sqlmap", "burp-suite"} <= web_ids
    assert {"trivy", "grype", "osv-scanner"} <= dependency_ids
    assert all(not item.execution_adapter for item in web_scanners)
    assert {item.tool_id for item in kali_tools} == {"nmap"}


def test_registry_rejects_duplicate_ids_and_supports_explicit_replacement() -> None:
    capability = ToolCapability(
        tool_id="custom-tool",
        display_name="Custom Tool",
        domains=("network",),
        supported_platforms=("linux",),
        actions=("passive_collection",),
    )
    registry = ToolCapabilityRegistry((capability,))

    with pytest.raises(ValueError, match="already registered"):
        registry.register(capability)

    replacement = capability.model_copy(
        update={"display_name": "Updated Tool"}, deep=True
    )
    registry.register(replacement, replace=True)

    updated_tool = registry.get("custom-tool")
    assert updated_tool is not None
    assert updated_tool.display_name == "Updated Tool"
