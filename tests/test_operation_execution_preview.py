"""Regression coverage for shared operation execution previews."""

from vre.application.operation_execution import (
    format_operation_execution_preview,
    operation_execution_preview,
)


def test_nmap_operation_preview_uses_real_adapter_argv_without_execution(tmp_path):
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    registry = create_default_tool_registry()
    capability = registry.get("nmap")
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    assert capability is not None
    store.save_profile(
        capability,
        {
            "service_version": True,
            "ports": "22,80,443",
            "timing": "T3",
            "retries": 2,
        },
    )

    preview = operation_execution_preview("nmap", profile_store=store)

    assert preview["adapter"] == "NmapAdapter"
    assert preview["profile"] == "quick_tcp"
    assert preview["argv"] == [
        "nmap", "-sT", "-T3", "-p", "22,80,443",
        "--max-retries", "2", "-sV", "-oX", "-", "--reason", "<target>",
    ]
    assert preview["target"] == "<target>"


def test_operation_preview_reports_adapter_defaults_for_each_worker_tool():
    expected = {
        "subfinder": "SubfinderAdapter",
        "dnsx": "DnsxAdapter",
        "httpx": "HttpxAdapter",
        "nuclei": "NucleiAdapter",
    }
    for tool_id, adapter_name in expected.items():
        preview = operation_execution_preview(tool_id)
        assert preview["adapter"] == adapter_name
        assert preview["argv"]
        assert "<target>" in preview["command"] or "<target>" in (preview["stdin_preview"] or "")


def test_core_only_operation_preview_explains_missing_external_adapter():
    lines = format_operation_execution_preview(None)
    assert any("no external Worker adapter" in line for line in lines)


def test_operation_preview_is_shared_and_never_invokes_process(monkeypatch):
    from vre.tools.adapter import SubprocessExecutor

    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("Execution preview must never invoke subprocesses.")

    monkeypatch.setattr(SubprocessExecutor, "execute", fail_if_called)
    lines = format_operation_execution_preview("nmap")
    assert any("Preview only" in line for line in lines)
    assert any("Effective argv:" in line for line in lines)


def test_stealth_strategy_description_supports_dict_and_model_values():
    from types import SimpleNamespace

    from vre.application.operation_execution import describe_stealth_strategy

    assert describe_stealth_strategy({
        "profile": "low_observability",
        "execution_mode": "analysis",
    }) == "low_observability / analysis"
    assert describe_stealth_strategy(SimpleNamespace(
        profile="standard",
        execution_mode="controlled_validation",
    )) == "standard / controlled_validation"
    assert describe_stealth_strategy(None) is None



def test_all_worker_previews_use_the_injected_saved_profile_store(tmp_path):
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    registry = create_default_tool_registry()
    settings = {
        "subfinder": {"recursive": True, "threads": 20, "additional_args": '["-exclude-ip"]'},
        "dnsx": {"a_records": True, "aaaa_records": False, "rate_limit": 30,
                 "additional_args": '["-retry","2"]'},
        "httpx": {"method": "HEAD", "threads": 3,
                  "additional_args": '["-match-code","200"]'},
        "nuclei": {"severity": "high,critical", "concurrency": 4,
                   "additional_args": '["-omit-raw"]'},
    }
    for tool_id, values in settings.items():
        capability = registry.get(tool_id)
        assert capability is not None
        store.save_profile(capability, values)

    for tool_id, values in settings.items():
        preview = operation_execution_preview(tool_id, profile_store=store)
        assert preview["saved_options"] == values
        assert preview["profile"] == "saved tool profile"
        assert all(str(value) in preview["argv"] for value in values.values()
                   if isinstance(value, int) and not isinstance(value, bool))
    assert "-recursive" in operation_execution_preview(
        "subfinder", profile_store=store
    )["argv"]
    assert "-exclude-ip" in operation_execution_preview(
        "subfinder", profile_store=store
    )["argv"]
    assert "-retry" in operation_execution_preview(
        "dnsx", profile_store=store
    )["argv"]
    assert "-match-code" in operation_execution_preview(
        "httpx", profile_store=store
    )["argv"]
    assert "-omit-raw" in operation_execution_preview(
        "nuclei", profile_store=store
    )["argv"]
    assert "-HEAD" not in operation_execution_preview(
        "httpx", profile_store=store
    )["argv"]
