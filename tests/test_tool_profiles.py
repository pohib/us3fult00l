from __future__ import annotations

import json

import pytest

from vre.application.tool_profiles import ToolOptionProfileStore
from vre.tools.registry import create_default_tool_registry


def _nmap_capability():
    capability = create_default_tool_registry().get("nmap")
    assert capability is not None
    return capability


def test_tool_option_profile_round_trips_and_resolves_explicit_overrides(tmp_path):
    capability = _nmap_capability()
    store = ToolOptionProfileStore(tmp_path / "tool-profiles.json")

    saved = store.save_profile(
        capability,
        {"timing": "T4", "service_version": True, "retries": 3},
    )

    assert saved == {"timing": "T4", "service_version": True, "retries": 3}
    assert store.get_profile("NMAP") == saved
    assert json.loads(store.path.read_text(encoding="utf-8")) == {
        "schema_version": 2,
        "profiles": {"nmap": saved},
        "presets": {},
    }

    resolved = store.resolve_options(
        capability,
        {
            "profile": "quick_tcp",
            "timing": None,
            "service_version": None,
            "default_scripts": False,
            "resolved_targets": "192.0.2.10",
        },
    )
    assert resolved == {
        "profile": "quick_tcp",
        "timing": "T4",
        "service_version": True,
        "default_scripts": False,
        "retries": 3,
        "resolved_targets": "192.0.2.10",
    }


def test_cli_tool_configure_reprompts_invalid_values_and_keeps_valid_entries(
    monkeypatch, tmp_path, capsys
):
    from vre import main

    profile_path = tmp_path / "tool-profiles.json"
    monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(profile_path))

    class InteractiveInput:
        @staticmethod
        def isatty() -> bool:
            return True

    monkeypatch.setattr(main.sys, "stdin", InteractiveInput())
    responses = iter(
        ["yes", "", "", "", "eleven", "3", "T4", "", "", "", "", "", "", "syn_tcp", "safe"]
    )
    monkeypatch.setattr("builtins.input", lambda: next(responses))

    main.run(["tools", "configure", "nmap"])

    saved = ToolOptionProfileStore(profile_path).get_profile("nmap")
    assert saved == {
        "service_version": True,
        "retries": 3,
        "timing": "T4",
        "scripts": "safe",
        "profile": "syn_tcp",
    }
    assert "Invalid value: retries must be an integer." in capsys.readouterr().out


def test_tool_option_profile_rejects_unknown_and_invalid_values(tmp_path):
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    capability = _nmap_capability()

    with pytest.raises(ValueError, match="Unsupported nmap option"):
        store.save_profile(capability, {"unsafe_flag": True})
    with pytest.raises(ValueError, match="timing"):
        store.save_profile(capability, {"timing": "T9"})
    with pytest.raises(ValueError, match="retries"):
        store.save_profile(capability, {"retries": 2_147_483_648})
    with pytest.raises(ValueError, match="service_version"):
        store.save_profile(capability, {"service_version": "true"})
    with pytest.raises(ValueError, match="ports"):
        store.save_profile(capability, {"ports": "22;id"})


def test_tool_option_profile_enforces_declared_conflicts(tmp_path):
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    capability = _nmap_capability()

    with pytest.raises(ValueError, match="Conflicting nmap options"):
        store.save_profile(
            capability,
            {"default_scripts": True, "scripts": "safe"},
        )


def test_tool_option_profile_reset_removes_only_the_selected_tool(tmp_path):
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    capability = _nmap_capability()
    store.save_profile(capability, {"timing": "T3"})

    assert store.reset_profile("nmap") is True
    assert store.get_profile("nmap") == {}
    assert store.reset_profile("nmap") is False
    assert store.path.exists() is False


def test_tool_option_profile_rejects_malformed_store(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text('{"schema_version": 99, "profiles": {}}', encoding="utf-8")
    store = ToolOptionProfileStore(path)

    with pytest.raises(ValueError, match="Unsupported or malformed"):
        store.list_profiles()


def test_nmap_adapter_applies_saved_profile_and_explicit_run_overrides(tmp_path):
    from vre.tools.nmap import NmapAdapter

    capability = _nmap_capability()
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    store.save_profile(
        capability,
        {"timing": "T4", "service_version": True, "retries": 3},
    )
    adapter = NmapAdapter(profile_store=store)

    profiled = adapter.build_command(
        target="192.0.2.10",
        options={"profile": "quick_tcp", "timing": None, "service_version": None},
    )
    assert "-T4" in profiled.args
    assert profiled.args.count("-sV") == 1
    assert profiled.args[profiled.args.index("--max-retries") + 1] == "3"

    overridden = adapter.build_command(
        target="192.0.2.10",
        options={
            "profile": "quick_tcp",
            "timing": "T1",
            "service_version": False,
        },
    )
    assert "-T1" in overridden.args
    assert "-sV" not in overridden.args

def test_tool_profile_accepts_arp_discovery_and_host_timeout(tmp_path):
    capability = _nmap_capability()
    store = ToolOptionProfileStore(tmp_path / "profiles.json")

    saved = store.save_profile(
        capability,
        {
            "arp_discovery": True,
            "host_timeout": "45s",
            "scan_delay": "250ms",
            "max_rate": 120,
            "source_port": 53000,
            "additional_args": '["--data-length","24"]',
        },
    )

    assert saved == {
        "arp_discovery": True,
        "host_timeout": "45s",
        "scan_delay": "250ms",
        "max_rate": 120,
        "source_port": 53000,
        "additional_args": '["--data-length","24"]',
    }
    assert store.get_profile("nmap") == saved

    with pytest.raises(ValueError, match="host_timeout"):
        store.save_profile(capability, {"host_timeout": "45 seconds"})
    with pytest.raises(ValueError, match="host_timeout"):
        store.save_profile(capability, {"host_timeout": "999999999999999s"})
    with pytest.raises(ValueError, match="additional_args"):
        store.save_profile(
            capability, {"additional_args": '["-iL","targets.txt"]'}
        )
    with pytest.raises(ValueError, match="max_rate"):
        store.save_profile(capability, {"max_rate": 2_147_483_648})



def test_named_tool_presets_round_trip_activate_and_delete(tmp_path):
    capability = _nmap_capability()
    store = ToolOptionProfileStore(tmp_path / "profiles.json")

    saved = store.save_named_preset(
        capability, "internal-audit", {"profile": "syn_tcp", "timing": "T4"}
    )
    assert saved == {"profile": "syn_tcp", "timing": "T4"}
    listed = store.list_named_presets("nmap")
    assert listed["internal-audit"] == saved
    assert listed["quick_tcp"] == {"profile": "quick_tcp"}
    assert listed["syn_tcp"] == {"profile": "syn_tcp"}

    activated = store.activate_named_preset(capability, "internal-audit")
    assert activated == saved
    assert store.get_profile("nmap") == saved

    assert store.delete_named_preset("nmap", "internal-audit") is True
    assert "internal-audit" not in store.list_named_presets("nmap")
    assert "quick_tcp" in store.list_named_presets("nmap")
    assert store.delete_named_preset("nmap", "internal-audit") is False


def test_named_tool_presets_validate_names_and_options(tmp_path):
    capability = _nmap_capability()
    store = ToolOptionProfileStore(tmp_path / "profiles.json")

    with pytest.raises(ValueError, match="Preset name"):
        store.save_named_preset(capability, "../unsafe", {"timing": "T4"})
    with pytest.raises(ValueError, match="reserved"):
        store.save_named_preset(capability, "quick_tcp", {"profile": "quick_tcp"})
    with pytest.raises(ValueError, match="timing"):
        store.save_named_preset(capability, "bad-timing", {"timing": "T9"})


def test_schema_v1_tool_profiles_migrate_without_losing_active_values(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text(
        json.dumps({
            "schema_version": 1,
            "profiles": {"nmap": {"timing": "T4"}},
        }),
        encoding="utf-8",
    )
    store = ToolOptionProfileStore(path)
    capability = _nmap_capability()

    assert store.get_profile("nmap") == {"timing": "T4"}
    store.save_named_preset(capability, "legacy-preserved", {"profile": "top_udp"})
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 2
    assert payload["profiles"]["nmap"] == {"timing": "T4"}
    assert payload["presets"]["nmap"]["legacy-preserved"] == {"profile": "top_udp"}



def test_cli_named_tool_presets_are_available_from_shell_commands(
    monkeypatch, tmp_path, capsys
):
    import json

    from vre.main import run

    monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(tmp_path / "profiles.json"))
    run([
        "tools", "configure", "nmap",
        "--options-json", '{"profile":"syn_tcp","timing":"T4"}', "--json",
    ])
    capsys.readouterr()

    run(["tools", "presets", "save", "nmap", "internal-audit"])
    capsys.readouterr()
    run(["tools", "configure", "nmap", "--options-json", '{"timing":"T1"}', "--json"])
    capsys.readouterr()

    run(["tools", "presets", "list", "nmap", "--json"])
    listed = json.loads(capsys.readouterr().out)
    assert listed["internal-audit"] == {"profile": "syn_tcp", "timing": "T4"}
    assert listed["quick_tcp"] == {"profile": "quick_tcp"}
    assert listed["syn_tcp"] == {"profile": "syn_tcp"}

    run(["tools", "presets", "use", "nmap", "internal-audit", "--json"])
    activated = json.loads(capsys.readouterr().out)
    assert activated["profile"] == {"profile": "syn_tcp", "timing": "T4"}

    run(["tools", "presets", "delete", "nmap", "internal-audit", "--json"])
    deleted = json.loads(capsys.readouterr().out)
    assert deleted["deleted"] is True



@pytest.mark.parametrize(
    ("tool_id", "tokens", "expected"),
    [
        ("subfinder", '["-exclude-ip"]', ("-exclude-ip",)),
        ("httpx", '["-match-code","200"]', ("-match-code", "200")),
        ("dnsx", '["-retry","2"]', ("-retry", "2")),
        ("nuclei", '["-omit-raw"]', ("-omit-raw",)),
    ],
)
def test_non_nmap_additional_args_are_validated_and_persisted(
    tmp_path, tool_id, tokens, expected
):
    registry = create_default_tool_registry()
    capability = registry.get(tool_id)
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / f"{tool_id}.json")
    saved = store.save_profile(capability, {"additional_args": tokens})
    assert saved["additional_args"] == tokens
    from vre.application.tool_profiles import validate_tool_additional_args
    assert validate_tool_additional_args(tool_id, tokens) == expected


@pytest.mark.parametrize(
    ("tool_id", "tokens"),
    [
        ("subfinder", '["example.com"]'),
        ("httpx", '["--url","https://other.example"]'),
        ("dnsx", '["--list","targets.txt"]'),
        ("nuclei", '["--target","https://other.example"]'),
        ("httpx", '["-match-code","200","extra-positional"]'),
    ],
)
def test_non_nmap_additional_args_cannot_replace_target_or_add_positionals(
    tmp_path, tool_id, tokens
):
    capability = create_default_tool_registry().get(tool_id)
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / f"{tool_id}.json")
    with pytest.raises(ValueError, match="additional_args"):
        store.save_profile(capability, {"additional_args": tokens})



@pytest.mark.parametrize(
    ("tool_id", "preset", "expected"),
    [
        ("subfinder", "wide-passive", {"all_sources": True, "recursive": True,
                                       "max_time": 30, "threads": 25}),
        ("dnsx", "address-only", {"a_records": True, "aaaa_records": True,
                                  "cname_records": False, "mx_records": False,
                                  "ns_records": False, "txt_records": False,
                                  "srv_records": False, "soa_records": False,
                                  "caa_records": False}),
        ("httpx", "head-metadata", {"method": "HEAD", "title": False,
                                    "content_type": False}),
        ("nuclei", "high-confidence", {"severity": "high,critical"}),
    ],
)
def test_builtin_presets_activate_for_every_worker_tool(
    tmp_path, tool_id, preset, expected
):
    registry = create_default_tool_registry()
    capability = registry.get(tool_id)
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / f"{tool_id}.json")
    assert store.list_named_presets(tool_id)[preset] == expected
    assert store.activate_named_preset(capability, preset) == expected
    assert store.get_profile(tool_id) == expected
