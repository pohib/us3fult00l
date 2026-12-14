from vre.tools.planner import select_tools
from vre.tools.registry import ToolCapability, ToolCapabilityRegistry


def test_selects_nmap_for_network_discovery_without_claiming_execution() -> None:
    result = select_tools(
        domain="network",
        action="low_impact_discovery",
        platform="kali",
        preferred_tool_id="nmap",
    )

    assert result.status == "candidate"
    assert result.selected_tool_id == "nmap"
    assert result.integration_level == "command_guidance"
    assert result.executable is True
    assert any("implemented APTT execution adapter" in reason for reason in result.reasons)
    assert any("scope" in constraint for constraint in result.constraints)


def test_platform_filter_excludes_unsupported_candidates() -> None:
    registry = ToolCapabilityRegistry((
        ToolCapability(
            tool_id="linux-only",
            display_name="Linux Only",
            domains=("network",),
            supported_platforms=("linux",),
            actions=("active_scan",),
        ),
        ToolCapability(
            tool_id="windows-tool",
            display_name="Windows Tool",
            domains=("network",),
            supported_platforms=("windows",),
            actions=("active_scan",),
        ),
    ))

    result = select_tools(
        domain="network", action="active_scan", platform="windows", registry=registry
    )

    assert [item.tool_id for item in result.candidates] == ["windows-tool"]


def test_preferred_tool_is_prioritized_only_when_compatible() -> None:
    registry = ToolCapabilityRegistry((
        ToolCapability(
            tool_id="a-tool",
            display_name="A Tool",
            domains=("network",),
            supported_platforms=("linux",),
            actions=("active_scan",),
            integration_level="catalog_only",
        ),
        ToolCapability(
            tool_id="z-tool",
            display_name="Z Tool",
            domains=("network",),
            supported_platforms=("linux",),
            actions=("active_scan",),
            integration_level="import_only",
        ),
    ))

    result = select_tools(
        domain="network",
        action="active_scan",
        platform="linux",
        preferred_tool_id="a-tool",
        registry=registry,
    )

    assert result.selected_tool_id == "a-tool"
    assert result.executable is False


def test_no_match_is_explicit_and_does_not_relax_filters() -> None:
    result = select_tools(
        domain="bluetooth", action="exploit_execution", platform="windows"
    )

    assert result.status == "no_match"
    assert result.selected_tool_id is None
    assert result.candidates == ()
    assert any("Do not broaden" in item for item in result.constraints)


def test_selection_order_is_deterministic_and_maturity_aware() -> None:
    registry = ToolCapabilityRegistry((
        ToolCapability(
            tool_id="catalog-z",
            display_name="A Catalog",
            domains=("web",),
            supported_platforms=("linux",),
            actions=("active_scan",),
        ),
        ToolCapability(
            tool_id="import-b",
            display_name="Z Import",
            domains=("web",),
            supported_platforms=("linux",),
            actions=("active_scan",),
            integration_level="import_only",
        ),
        ToolCapability(
            tool_id="guidance-c",
            display_name="M Guidance",
            domains=("web",),
            supported_platforms=("linux",),
            actions=("active_scan",),
            integration_level="command_guidance",
        ),
    ))

    result = select_tools(domain="web", action="active_scan", registry=registry)

    assert [item.tool_id for item in result.candidates] == [
        "guidance-c", "import-b", "catalog-z"
    ]
    assert result.candidates == select_tools(
        domain="web", action="active_scan", registry=registry
    ).candidates


def test_catalog_only_entries_are_never_reported_executable() -> None:
    result = select_tools(
        domain="web", action="active_scan", platform="kali",
        preferred_tool_id="ffuf",
    )

    assert result.selected_tool_id == "ffuf"
    assert result.integration_level == "catalog_only"
    assert result.executable is False
    assert any("must not be launched" in item for item in result.constraints)
