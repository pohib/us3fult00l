import pytest

from vre.tools.nmap import NmapAdapter


def test_nmap_adapter_builds_bounded_argv_for_single_target() -> None:
    adapter = NmapAdapter()
    command = adapter.build_command(target="192.0.2.10", options={})

    assert command.executable == "nmap"
    assert command.args == (
        "-sT", "-T2", "-F", "-oX", "-", "--reason", "192.0.2.10"
    )


def test_nmap_adapter_normalizes_ipv6_and_cidr() -> None:
    adapter = NmapAdapter()

    ipv6 = adapter.build_command(target="2001:db8::1", options={})
    cidr = adapter.build_command(target="192.0.2.0/24", options={})

    assert ipv6.args[-1] == "2001:db8::1"
    assert cidr.args[-1] == "192.0.2.0/24"


def test_nmap_adapter_normalizes_idn_hostname() -> None:
    command = NmapAdapter().build_command(target="пример.рф", options={})

    assert command.args[-1] == "xn--e1afmkfd.xn--p1ai"


@pytest.mark.parametrize(
    "target",
    [
        "-sS",
        "https://example.com",
        "example.com,other.example",
        "example.com\n--script=default",
        "192.0.2.1/99",
        "host;touch /tmp/pwned",
    ],
)
def test_nmap_adapter_rejects_non_single_or_option_like_targets(target: str) -> None:
    with pytest.raises(ValueError):
        NmapAdapter().build_command(target=target, options={})


def test_nmap_adapter_rejects_unsupported_profiles() -> None:
    with pytest.raises(ValueError, match="quick_tcp"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "arbitrary"}
        )
