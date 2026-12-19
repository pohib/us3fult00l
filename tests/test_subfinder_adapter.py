from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from vre.tools.adapter import ProcessResult
from vre.tools.subfinder import SubfinderAdapter


def _process(output: str) -> ProcessResult:
    now = datetime.now(UTC)
    return ProcessResult(
        exit_code=0,
        stdout=output.encode(),
        stderr=b"",
        started_at=now,
        finished_at=now,
        duration_seconds=0.0,
    )


def test_subfinder_normalizes_domain_and_builds_jsonl_command() -> None:
    command = SubfinderAdapter().build_command(
        target="Example.COM.", executable_path="/usr/bin/subfinder"
    )
    assert command.executable == "/usr/bin/subfinder"
    assert command.target == "example.com"
    assert command.args == ("-d", "example.com", "-silent", "-json")


def test_subfinder_parses_deduplicated_in_scope_jsonl_observations() -> None:
    output = "\n".join(
        [
            json.dumps({"host": "WWW.Example.com", "source": "crtsh"}),
            json.dumps({"host": "www.example.com.", "source": "dnsdumpster"}),
            json.dumps({"host": "api.example.com", "source": ["crtsh", "wayback"]}),
            json.dumps({"host": "example.net", "source": "external"}),
        ]
    )
    observations = SubfinderAdapter().parse_output(
        _process(output), root_domain="example.com"
    )
    assert [(item.hostname, item.sources) for item in observations] == [
        ("api.example.com", ("crtsh", "wayback")),
        ("www.example.com", ("crtsh", "dnsdumpster")),
    ]


@pytest.mark.parametrize(
    "output",
    [
        '{"source":"crtsh"}',
        '["www.example.com"]',
        '{"host":"bad host.example.com"}',
        '{invalid json}',
    ],
)
def test_subfinder_rejects_malformed_or_invalid_observations(output: str) -> None:
    with pytest.raises(ValueError):
        SubfinderAdapter().parse_output(_process(output), root_domain="example.com")


def test_subfinder_applies_saved_native_options(tmp_path) -> None:
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    capability = create_default_tool_registry().get("subfinder")
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    store.save_profile(capability, {
        "recursive": True, "sources": "crtsh,wayback", "timeout": 25,
        "max_time": 15, "threads": 20, "rate_limit": 50,
    })
    command = SubfinderAdapter(profile_store=store).build_command(target="example.com")
    assert {"-recursive", "-s", "crtsh,wayback", "-timeout", "25",
            "-max-time", "15", "-t", "20", "-rl", "50"} <= set(command.args)


def test_subfinder_rejects_unknown_profile_options(tmp_path) -> None:
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    capability = create_default_tool_registry().get("subfinder")
    assert capability is not None
    with pytest.raises(ValueError, match="Unsupported subfinder option"):
        ToolOptionProfileStore(tmp_path / "profiles.json").save_profile(
            capability, {"unknown_option": True}
        )
