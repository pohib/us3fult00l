import hashlib
from datetime import UTC, datetime

import pytest

from vre.core.exceptions import ScanParseError
from vre.tools.adapter import ProcessResult
from vre.tools.nmap import NmapAdapter


def test_nmap_adapter_builds_bounded_argv_for_single_target() -> None:
    adapter = NmapAdapter()
    command = adapter.build_command(target="192.0.2.10", options={})

    assert command.executable == "nmap"
    assert command.args == (
        "-sT",
        "-T2",
        "-F",
        "-oX",
        "-",
        "--reason",
        "192.0.2.10",
    )


@pytest.mark.parametrize(
    ("profile", "expected_args"),
    [
        ("quick_tcp", ("-sT", "-T2", "-F")),
        ("top_tcp", ("-sT", "-T2", "--top-ports", "1000")),
        ("syn_tcp", ("-sS", "-T2", "--top-ports", "1000")),
        ("full_tcp", ("-sT", "-T2", "-p-")),
        ("os_detection", ("-sS", "-T2", "--top-ports", "1000", "-O")),
        ("nse", ("-sT", "-T2", "--top-ports", "1000", "--script", "default,safe")),
        ("top_udp", (
            "-sU", "-sV", "--version-light", "-T2",
            "--max-retries", "2", "--top-ports", "100",
        )),
        ("common_udp", (
            "-sU", "-sV", "--version-light", "-T2",
            "--max-retries", "1", "-p",
            "53,67,68,69,123,137,138,161,162,389,500,514,520,623,631,1434,1900,4500,5353,11211",
        )),
        ("tcp_udp", ("-sT", "-sU", "-T2", "--max-retries", "1", "--top-ports", "100")),
    ],
)
def test_nmap_adapter_builds_supported_discovery_profiles(profile, expected_args) -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={"profile": profile},
    )

    assert command.args == (
        *expected_args,
        "-oX",
        "-",
        "--reason",
        "192.0.2.10",
    )


@pytest.mark.parametrize(
    ("ports", "expected"),
    [
        ("22,80,443", ("-p", "22,80,443")),
        ("1-1024", ("-p", "1-1024")),
        ("22,80-90,443", ("-p", "22,80-90,443")),
    ],
)
def test_nmap_adapter_overrides_profile_port_defaults(ports, expected) -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10", options={"profile": "top_tcp", "ports": ports}
    )
    assert "--top-ports" not in command.args
    assert command.args[:4] == ("-sT", "-T2", *expected)


@pytest.mark.parametrize(
    "ports",
    ["0", "65536", "80-22", "22,22", "20-30,25", "-p80", "80;id", "1-65536"],
)
def test_nmap_adapter_rejects_invalid_port_selectors(ports) -> None:
    with pytest.raises(ValueError, match="ports"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "top_tcp", "ports": ports}
        )


def test_nmap_adapter_normalizes_and_executes_ipv6_and_cidr_targets() -> None:
    adapter = NmapAdapter()

    ipv6 = adapter.build_command(target="2001:db8::1", options={})
    cidr = adapter.build_command(target="192.0.2.0/24", options={})

    assert ipv6.args[-1] == "2001:db8::1"
    assert adapter.normalize_target("192.0.2.0/24") == "192.0.2.0/24"
    assert cidr.args[-1] == "192.0.2.0/24"


def test_nmap_adapter_normalizes_idn_and_accepts_hostname_targets() -> None:
    adapter = NmapAdapter()

    assert adapter.normalize_target("пример.рф") == "xn--e1afmkfd.xn--p1ai"
    command = adapter.build_command(target="пример.рф", options={})
    assert command.args[-1] == "xn--e1afmkfd.xn--p1ai"


def test_nmap_adapter_pins_validated_resolved_hostname_addresses() -> None:
    command = NmapAdapter().build_command(
        target="scanner.example.test",
        options={"resolved_targets": "192.0.2.10,2001:db8::10"},
    )
    assert command.target == "scanner.example.test"
    assert command.args[-1] == "192.0.2.10,2001:db8::10"


@pytest.mark.parametrize(
    "resolved_targets",
    ["", "192.0.2.1,example.test", "192.0.2.1,192.0.2.1"],
)
def test_nmap_adapter_rejects_invalid_resolved_hostname_addresses(resolved_targets) -> None:
    with pytest.raises(ValueError, match="Resolved Nmap"):
        NmapAdapter().build_command(
            target="scanner.example.test",
            options={"resolved_targets": resolved_targets},
        )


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
    with pytest.raises(ValueError, match="profile"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "arbitrary"}
        )


def test_nmap_adapter_combined_profile_selects_authorized_protocols() -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10", options={"profile": "tcp_udp", "protocols": "udp"}
    )
    assert command.args[:6] == ("-sU", "-T2", "--max-retries", "1", "--top-ports", "100")


def test_nmap_adapter_rejects_invalid_combined_protocol_selector() -> None:
    with pytest.raises(ValueError, match="Combined Nmap protocols"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "tcp_udp", "protocols": "tcp,icmp"}
        )


def test_nmap_adapter_rejects_non_string_profile_values() -> None:
    with pytest.raises(
        ValueError,
        match="Invalid value for profile|Supported Nmap discovery profiles",
    ):
        NmapAdapter().build_command(
            target="192.0.2.10",
            options={"profile": ["top_udp"]},
        )



@pytest.mark.parametrize("timing", ["T0", "T1", "T2", "T3", "T4", "T5"])
def test_nmap_adapter_accepts_timing_templates(timing) -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10", options={"profile": "top_tcp", "timing": timing}
    )
    assert f"-{timing}" in command.args


@pytest.mark.parametrize("timing", ["T6", "T-1", "4", "--script", "T2;id"])
def test_nmap_adapter_rejects_invalid_timing_templates(timing) -> None:
    with pytest.raises(ValueError, match="timing"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "top_tcp", "timing": timing}
        )


@pytest.mark.parametrize("retries", ["0", "1", "5", "10"])
def test_nmap_adapter_accepts_retry_limits(retries) -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10", options={"profile": "top_udp", "retries": retries}
    )
    assert command.args[command.args.index("--max-retries") + 1] == retries

def test_nmap_adapter_rejects_retry_limits_above_ten() -> None:
    with pytest.raises(ValueError, match="retries"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "top_udp", "retries": "11"}
        )


@pytest.mark.parametrize("retries", ["-1", "2147483648", "1.5", "x", "--script"])
def test_nmap_adapter_rejects_invalid_retry_limits(retries) -> None:
    with pytest.raises(ValueError, match="retries"):
        NmapAdapter().build_command(
            target="192.0.2.10", options={"profile": "top_tcp", "retries": retries}
        )


def test_nmap_adapter_parses_xml_and_preserves_source_hash() -> None:
    xml = (
        '<nmaprun><host><status state="up"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/>'
        '<os><osmatch name="Linux 5.x" accuracy="98"/></os>'
        '<hostscript><script id="smb-os-discovery" '
        'output="Linux CVE-2026-1234 https://example.test"/></hostscript>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="Example HTTP" version="1.2"/>'
        '</port></ports></host></nmaprun>'
    )
    now = datetime.now(UTC)
    result = ProcessResult(
        exit_code=0,
        stdout=xml.encode(),
        stderr=b"",
        started_at=now,
        finished_at=now,
        duration_seconds=0.01,
    )

    parsed = NmapAdapter.parse_output(result, source_name="nmap-run-1.xml")

    assert parsed.parser == "nmap_xml"
    assert parsed.source_name == "nmap-run-1.xml"
    assert parsed.source_sha256 == hashlib.sha256(xml.encode()).hexdigest()
    assert parsed.services[0].host == "192.0.2.10"
    assert parsed.services[0].port == 80
    assert parsed.services[0].product == "Example HTTP"
    assert parsed.hosts[0].os_matches == ["Linux 5.x"]
    assert parsed.findings[0].finding_id == "smb-os-discovery"
    assert parsed.findings[0].cve_ids == ["CVE-2026-1234"]


def test_nmap_adapter_does_not_accept_nonzero_process_output() -> None:
    now = datetime.now(UTC)
    result = ProcessResult(
        exit_code=1,
        stdout=b"<nmaprun/>",
        stderr=b"failed",
        started_at=now,
        finished_at=now,
        duration_seconds=0.01,
    )

    with pytest.raises(ScanParseError, match="status 1"):
        NmapAdapter.parse_output(result)



def test_nmap_adapter_rejects_nse_selector_injection() -> None:
    invalid_selectors = (
        "default;id", "../script", "default or vuln", "-sV", "default\n--script=all"
    )
    for scripts in invalid_selectors:
        with pytest.raises(ValueError, match="NSE scripts"):
            NmapAdapter().build_command(
                target="192.0.2.10", options={"profile": "nse", "scripts": scripts}
            )


def test_nmap_adapter_builds_service_detection_for_explicit_ports() -> None:
    command = NmapAdapter().build_service_detection_command(
        target="192.0.2.10",
        ports=(443, 22, 8080),
        executable_path="/usr/bin/nmap",
    )

    assert command.executable == "/usr/bin/nmap"
    assert command.target == "192.0.2.10"
    assert command.args == (
        "-sT",
        "-sV",
        "--version-light",
        "-T2",
        "-p",
        "22,443,8080",
        "-oX",
        "-",
        "--reason",
        "192.0.2.10",
    )


def test_nmap_adapter_service_detection_accepts_more_than_100_ports() -> None:
    ports = tuple(range(1, 102))
    command = NmapAdapter().build_service_detection_command(
        target="192.0.2.10", ports=ports
    )

    assert command.args[4] == "-p"
    assert len(command.args[5].split(",")) == 101


@pytest.mark.parametrize(
    "ports",
    [
        (),
        (0,),
        (65536,),
        (True,),
        (22, 22),
        tuple(range(1, 65537)),
    ],
)
def test_nmap_adapter_rejects_invalid_service_detection_ports(ports) -> None:
    with pytest.raises(ValueError):
        NmapAdapter().build_service_detection_command(
            target="192.0.2.10",
            ports=ports,
        )


def test_nmap_adapter_service_detection_pins_hostname_targets() -> None:
    command = NmapAdapter().build_service_detection_command(
        target="scanner.example.test",
        ports=(443,),
        resolved_targets="192.0.2.10,2001:db8::10",
    )
    assert command.args[-1] == "192.0.2.10,2001:db8::10"


def test_nmap_adapter_service_detection_accepts_cidr_targets() -> None:
    command = NmapAdapter().build_service_detection_command(
        target="192.0.2.0/24",
        ports=(443,),
    )
    assert command.args[-1] == "192.0.2.0/24"


def test_nmap_adapter_supports_explicit_native_flags_without_duplicates() -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={
            "profile": "top_tcp",
            "service_version": True,
            "default_scripts": True,
            "os_detection": True,
            "timing": "T4",
            "ports": "22,80,443",
        },
    )

    assert command.args.count("-sV") == 1
    assert command.args.count("-sC") == 1
    assert command.args.count("-O") == 1
    assert command.args.count("-T4") == 1
    assert command.args.count("-p") == 1
    assert command.args[command.args.index("-p") + 1] == "22,80,443"


def test_nmap_adapter_accepts_custom_nse_scripts_outside_nse_profile() -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={"profile": "top_tcp", "scripts": "http-title,safe"},
    )

    assert command.args.count("--script") == 1
    assert command.args[command.args.index("--script") + 1] == "http-title,safe"


def test_nmap_adapter_rejects_conflicting_default_and_custom_scripts() -> None:
    with pytest.raises(ValueError, match="-sC conflicts"):
        NmapAdapter().build_command(
            target="192.0.2.10",
            options={
                "profile": "top_tcp",
                "default_scripts": True,
                "scripts": "http-title",
            },
        )


@pytest.mark.parametrize("key", ["service_version", "default_scripts", "os_detection"])
def test_nmap_adapter_rejects_non_boolean_native_flags(key: str) -> None:
    with pytest.raises(ValueError, match=key):
        NmapAdapter().build_command(
            target="192.0.2.10",
            options={"profile": "top_tcp", key: "yes"},
        )


def test_nmap_explicit_false_overrides_flags_in_profile_defaults() -> None:
    os_profile = NmapAdapter().build_command(
        target="192.0.2.10",
        options={"profile": "os_detection", "os_detection": False},
    )
    udp_profile = NmapAdapter().build_command(
        target="192.0.2.10",
        options={"profile": "top_udp", "service_version": False},
    )

    assert "-O" not in os_profile.args
    assert "-sV" not in udp_profile.args
    assert "--version-light" not in udp_profile.args


def test_nmap_automatic_option_values_preserve_profile_defaults() -> None:
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={"profile": "top_udp"},
    )

    assert "-sV" in command.args

def test_nmap_adapter_exposes_arp_discovery_and_host_timeout():
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={
            "profile": "top_tcp",
            "arp_discovery": True,
            "host_timeout": "2m",
        },
    )
    assert "-PR" in command.args
    assert command.args[command.args.index("--host-timeout") + 1] == "2m"


@pytest.mark.parametrize("duration", ["0s", "-1s", "30", "1d", "30s;id", "999999999999999s"])
def test_nmap_adapter_rejects_invalid_host_timeout(duration):
    with pytest.raises(ValueError, match="host_timeout"):
        NmapAdapter().build_command(
            target="192.0.2.10",
            options={"profile": "top_tcp", "host_timeout": duration},
        )


def test_nmap_adapter_rejects_non_boolean_arp_discovery():
    with pytest.raises(ValueError, match="arp_discovery"):
        NmapAdapter().build_command(
            target="192.0.2.10",
            options={"profile": "top_tcp", "arp_discovery": "-PR"},
        )



def test_nmap_adapter_builds_advanced_rate_delay_and_additional_argv():
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={
            "profile": "top_tcp",
            "scan_delay": "250ms",
            "max_rate": 120,
            "source_port": 53000,
            "additional_args": '["--data-length","24","--ttl","64"]',
        },
    )
    assert command.args[:4] == ("-sT", "-T2", "--top-ports", "1000")
    assert command.args[4:12] == (
        "--scan-delay", "250ms", "--max-rate", "120",
        "-g", "53000", "--data-length", "24",
    )
    assert "--ttl" in command.args
    assert command.args[-4:] == ("-oX", "-", "--reason", "192.0.2.10")


@pytest.mark.parametrize(
    "additional_args",
    [
        "not-json",
        '{"--script":"all"}',
        '["192.0.2.99"]',
        '["-oX","other.xml"]',
        '["-iL","targets.txt"]',
        '["-iL=targets.txt"]',
        '["--append-output=output.txt"]',
        '["--output-to","other.xml"]',
        '["-sV","192.0.2.99"]',
        '["--data-length"]',
    ],
)
def test_nmap_adapter_rejects_invalid_or_target_output_overriding_additional_args(
    additional_args,
):
    with pytest.raises(ValueError, match="additional_args|target/output"):
        NmapAdapter().build_command(
            target="192.0.2.10",
            options={"profile": "top_tcp", "additional_args": additional_args},
        )


def test_nmap_adapter_preserves_spaces_and_shell_metacharacters_as_argv_data():
    command = NmapAdapter().build_command(
        target="192.0.2.10",
        options={
            "profile": "top_tcp",
            "additional_args": '["--script-args","http.useragent=Mozilla; foo=bar"]',
        },
    )
    assert command.args[-6:-4] == (
        "--script-args", "http.useragent=Mozilla; foo=bar"
    )


def test_nmap_adapter_rejects_invalid_advanced_tuning_values():
    adapter = NmapAdapter()
    for options in (
        {"scan_delay": "0s"},
        {"scan_delay": "999999999999999s"},
        {"max_rate": 0},
        {"max_rate": 2_147_483_648},
        {"source_port": 0},
        {"source_port": 65536},
    ):
        with pytest.raises(ValueError):
            adapter.build_command(
                target="192.0.2.10", options={"profile": "top_tcp", **options}
            )
