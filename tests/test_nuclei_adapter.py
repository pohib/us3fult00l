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
