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


def test_subfinder_rejects_unknown_command_options() -> None:
    with pytest.raises(ValueError, match="unrecognized"):
        SubfinderAdapter().build_command(
            target="example.com", options={"recursive": "true"}
        )
