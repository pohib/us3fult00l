from __future__ import annotations

import pytest

from vre.tools.nuclei import NucleiAdapter


def test_nuclei_normalizes_host_and_preserves_url_path() -> None:
    assert NucleiAdapter.normalize_target("Example.COM") == "https://example.com/"
    assert NucleiAdapter.normalize_target("http://example.com:8080/admin") == (
        "http://example.com:8080/admin"
    )


@pytest.mark.parametrize(
    "target",
    [
        "",
        "https://user:pass@example.com/",
        "https://example.com/?token=x",
        "https://example.com/#fragment",
        "https://example.com:99999/",
        "example.com,other.example",
        "https://bad host/",
    ],
)
def test_nuclei_rejects_ambiguous_or_unsafe_targets(target: str) -> None:
    with pytest.raises(ValueError):
        NucleiAdapter.normalize_target(target)


def test_nuclei_command_is_argv_only_and_bounded() -> None:
    command = NucleiAdapter().build_command(
        target="https://example.com", executable_path="/usr/bin/nuclei"
    )
    assert command.executable == "/usr/bin/nuclei"
    assert command.target == "https://example.com/"
    assert command.args[:4] == ("-u", "https://example.com/", "-jsonl", "-silent")
    assert "-rate-limit" in command.args
    assert command.args[command.args.index("-rate-limit") + 1] == "10"
    assert command.args[command.args.index("-concurrency") + 1] == "1"
    assert command.args[command.args.index("-retries") + 1] == "0"



def test_nuclei_applies_saved_scan_profile(tmp_path) -> None:
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    capability = create_default_tool_registry().get("nuclei")
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    store.save_profile(capability, {
        "severity": "medium,high,critical", "tags": "misconfig,exposure",
        "exclude_tags": "dos", "templates": "http/cves",
        "rate_limit": 25, "bulk_size": 2, "concurrency": 4,
        "retries": 1, "timeout": 12,
    })
    command = NucleiAdapter(profile_store=store).build_command(target="https://example.com")
    assert command.args[command.args.index("-severity") + 1] == "medium,high,critical"
    assert command.args[command.args.index("-tags") + 1] == "misconfig,exposure"
    assert command.args[command.args.index("-etags") + 1] == "dos"
    assert command.args[command.args.index("-t") + 1] == "http/cves"
    assert command.args[command.args.index("-rate-limit") + 1] == "25"
    assert command.args[command.args.index("-concurrency") + 1] == "4"
