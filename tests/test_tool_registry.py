from __future__ import annotations

import pytest

from vre.tools.registry import (
    ToolCapability,
    ToolCapabilityRegistry,
    create_default_tool_registry,
)


def test_builtin_registry_marks_the_implemented_nmap_adapter_as_executable() -> None:
    registry = create_default_tool_registry()

    nmap = registry.get("NMAP")

    assert nmap is not None
    assert nmap.integration_level == "command_guidance"
    assert nmap.execution_adapter is True
    assert registry.supports("nmap", "low_impact_discovery")
    assert registry.can_execute("nmap", "active_scan")
    assert registry.can_execute("nmap", "low_impact_discovery")
    assert not registry.can_execute("nmap", "exploit_execution")
    assert not registry.supports("nmap", "persistence")

    host_shell = registry.get("host-shell")
    assert host_shell is not None
    assert host_shell.integration_level == "command_guidance"
    assert host_shell.execution_adapter is False
    assert registry.supports("host-shell", "authenticated_check")
    assert not registry.can_execute("host-shell", "authenticated_check")

    windows_shell = registry.get("windows-shell")
    assert windows_shell is not None
    assert windows_shell.integration_level == "command_guidance"
    assert windows_shell.execution_adapter is False
    assert registry.supports("windows-shell", "authenticated_check")
    assert not registry.can_execute("windows-shell", "authenticated_check")


def test_builtin_registry_marks_the_implemented_subfinder_adapter_as_executable() -> None:
    registry = create_default_tool_registry()

    subfinder = registry.get("SUBFINDER")

    assert subfinder is not None
    assert subfinder.integration_level == "command_guidance"
    assert subfinder.execution_adapter is True
    assert registry.supports("subfinder", "passive_collection")
    assert registry.can_execute("subfinder", "passive_collection")
    assert not registry.can_execute("subfinder", "active_scan")


def test_builtin_registry_marks_httpx_low_impact_adapter_as_executable() -> None:
    registry = create_default_tool_registry()
    httpx = registry.get("HTTPX")
    assert httpx is not None
    assert httpx.execution_adapter is True
    assert registry.supports("httpx", "low_impact_discovery")
    assert registry.can_execute("httpx", "low_impact_discovery")
    assert not registry.can_execute("httpx", "active_scan")


def test_registry_filters_by_domain_and_action() -> None:
    registry = create_default_tool_registry()

    web_scanners = registry.list(domain="WEB", action="active_scan")
    dependency_tools = registry.list(domain="dependency")
    kali_tools = registry.list(platform="KALI", import_format="nmap_xml")

    web_ids = {item.tool_id for item in web_scanners}
    dependency_ids = {item.tool_id for item in dependency_tools}

    assert {"nuclei", "owasp-zap", "nikto", "sqlmap", "burp-suite"} <= web_ids
    assert {"trivy", "grype", "osv-scanner"} <= dependency_ids
    assert next(item.execution_adapter for item in web_scanners if item.tool_id == "nuclei")
    assert all(
        not item.execution_adapter
        for item in web_scanners
        if item.tool_id != "nuclei"
    )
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


def test_expanded_catalog_covers_major_pentest_domains_without_claiming_adapters() -> None:
    registry = create_default_tool_registry()
    tools = registry.list()

    assert len(tools) >= 50
    assert {
        "amass",
        "subfinder",
        "ffuf",
        "feroxbuster",
        "bloodhound",
        "netexec",
        "aircrack-ng",
        "bettercap",
        "mobsf",
        "frida",
        "prowler",
        "kubescape",
        "semgrep",
        "binwalk",
        "wireshark",
        "zeek",
        "hashcat",
        "hydra",
        "metasploit-framework",
        "searchsploit",
    } <= {item.tool_id for item in tools}
    assert all(
        not item.execution_adapter
        for item in tools
        if item.tool_id not in {"nmap", "subfinder", "httpx", "dnsx", "nuclei"}
    )
    catalog_only_ids = {
        "nmap", "subfinder", "dnsx", "host-shell", "windows-shell", "nuclei",
        "owasp-zap", "nikto", "sqlmap", "whatweb", "masscan", "trivy", "httpx",
        "nessus", "openvas", "burp-suite", "grype", "osv-scanner",
    }
    assert all(
        item.integration_level == "catalog_only"
        for item in tools
        if item.tool_id not in catalog_only_ids
    )


def test_catalog_filters_cover_wireless_mobile_cloud_and_packet_capture() -> None:
    registry = create_default_tool_registry()

    assert {"kismet", "aircrack-ng"} <= {
        item.tool_id for item in registry.list(domain="wifi")
    }
    assert {"mobsf", "jadx", "apktool", "frida"} <= {
        item.tool_id for item in registry.list(domain="mobile")
    }
    assert {"prowler", "scoutsuite"} <= {
        item.tool_id for item in registry.list(domain="cloud")
    }
    assert {"wireshark", "tshark", "tcpdump"} <= {
        item.tool_id for item in registry.list(import_format="pcap")
    }

def test_macos_is_supported_as_a_target_domain_and_platform() -> None:
    registry = create_default_tool_registry()

    osquery = registry.get("osquery")

    assert osquery is not None
    assert "macos" in osquery.domains
    assert "macos" in osquery.supported_platforms
    assert registry.list(domain="macos")



def test_executable_capability_contract_matches_worker_dispatch_registry() -> None:
    from vre.tools.registry import EXECUTABLE_WORKER_TOOL_IDS

    registry = create_default_tool_registry()
    advertised = {
        item.tool_id for item in registry.list() if item.execution_adapter
    }

    assert advertised == set(EXECUTABLE_WORKER_TOOL_IDS)
    assert set(EXECUTABLE_WORKER_TOOL_IDS) == {
        "nmap", "subfinder", "httpx", "dnsx", "nuclei"
    }


def test_nmap_registry_exposes_machine_readable_native_option_metadata() -> None:
    nmap = create_default_tool_registry().get("nmap")

    assert nmap is not None
    options = {item.key: item for item in nmap.options}
    assert {
        "service_version", "default_scripts", "os_detection", "ports",
        "retries", "timing", "scripts",
    } <= set(options)
    assert options["service_version"].flag == "-sV"
    assert options["default_scripts"].flag == "-sC"
    assert options["os_detection"].flag == "-O"
    assert options["ports"].flag == "-p"
    assert options["retries"].flag == "--max-retries"
    assert options["retries"].minimum == 0
    assert options["retries"].maximum == 10
    assert options["timing"].choices == ("T0", "T1", "T2", "T3", "T4", "T5")
    assert options["scripts"].flag == "--script"
    assert "default_scripts" in options["scripts"].conflicts
    assert all(option.scope_required for option in options.values())
    assert not any(option.approval_required for option in options.values())
