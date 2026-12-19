import json
from datetime import UTC, datetime, timedelta

import pytest

from vre.tools.adapter import ProcessResult
from vre.tools.dnsx import DnsxAdapter


def _process(output: bytes) -> ProcessResult:
    now = datetime.now(UTC)
    return ProcessResult(
        exit_code=0,
        stdout=output,
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )


def test_dnsx_command_is_bounded_to_one_domain() -> None:
    command = DnsxAdapter().build_command(target="Example.COM.")
    assert command.target == "example.com"
    assert command.stdin_data == b"example.com\n"
    assert "-w" not in command.args
    assert "-recon" not in command.args
    assert "-axfr" not in command.args
    assert {"-srv", "-soa", "-caa"} <= set(command.args)
    assert "-ptr" not in command.args
    assert command.args[command.args.index("-retry") + 1] == "1"


@pytest.mark.parametrize(
    "target",
    ["*.example.com", "https://example.com", "192.0.2.1", "192.0.2.0/24", "bad..example.com"],
)
def test_dnsx_rejects_non_domain_targets(target: str) -> None:
    with pytest.raises(ValueError):
        DnsxAdapter.normalize_target(target)


def test_dnsx_parser_normalizes_records_and_filters_unrelated_hosts() -> None:
    raw = b"\n".join(
        [
            json.dumps(
                {
                    "host": "example.com",
                    "a": ["192.0.2.9", "192.0.2.8"],
                    "aaaa": ["2001:db8::9"],
                    "mx": ["10 mail.example.com."],
                    "txt": [" v=spf1 -all "],
                }
            ).encode(),
            b'{"host":"other.invalid","a":["203.0.113.1"]}',
        ]
    )
    result = DnsxAdapter().parse_output(_process(raw), target="example.com")
    assert len(result) == 1
    assert result[0].a == ("192.0.2.8", "192.0.2.9")
    assert result[0].aaaa == ("2001:db8::9",)
    assert result[0].mx == ("10 mail.example.com.",)
    assert result[0].txt == (" v=spf1 -all ",)


def test_dnsx_parser_rejects_malformed_json_and_record_shapes() -> None:
    with pytest.raises(ValueError, match="JSONL"):
        DnsxAdapter().parse_output(_process(b"{bad"), target="example.com")
    with pytest.raises(ValueError, match="invalid 'a'"):
        DnsxAdapter().parse_output(
            _process(b'{"host":"example.com","a":[42]}'),
            target="example.com",
        )



@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("a", "not-an-ip", "invalid A address"),
        ("a", "2001:db8::1", "IPv6 address in the A"),
        ("aaaa", "192.0.2.1", "IPv4 address in the AAAA"),
    ],
)
def test_dnsx_parser_rejects_invalid_or_wrong_family_ip_records(
    field: str, value: str, message: str
) -> None:
    records = value if field == "soa" and isinstance(value, list) else [value]
    raw = json.dumps({"host": "example.com", field: records}).encode()
    with pytest.raises(ValueError, match=message):
        DnsxAdapter().parse_output(_process(raw), target="example.com")


def test_dnsx_parser_merges_duplicate_lines_without_losing_record_types() -> None:
    raw = b"\n".join(
        [
            json.dumps({
                "host": "example.com",
                "a": ["192.0.2.10"],
                "cname": ["edge.example.net."],
                "mx": ["10 mail.example.com."],
            }).encode(),
            json.dumps({
                "host": "EXAMPLE.COM.",
                "a": ["192.0.2.11", "192.0.2.10"],
                "aaaa": ["2001:0db8::10"],
                "ns": ["ns1.example.com."],
                "txt": ["v=spf1 -all"],
            }).encode(),
        ]
    )
    result = DnsxAdapter().parse_output(_process(raw), target="example.com")
    assert len(result) == 1
    assert result[0].a == ("192.0.2.10", "192.0.2.11")
    assert result[0].aaaa == ("2001:db8::10",)
    assert result[0].cname == ("edge.example.net.",)
    assert result[0].mx == ("10 mail.example.com.",)
    assert result[0].ns == ("ns1.example.com.",)
    assert result[0].txt == ("v=spf1 -all",)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("cname", "bad..example.net.", "invalid CNAME hostname"),
        ("cname", "bad_name.example.net.", "invalid CNAME hostname"),
        ("ns", "ns1..example.net.", "invalid NS hostname"),
        ("ns", " ns1.example.net.", "invalid NS hostname"),
        ("mx", "mail.example.net.", "invalid MX record"),
        ("mx", "65536 mail.example.net.", "out-of-range MX preference"),
        ("mx", "10 bad_name.example.net.", "invalid MX hostname"),
        ("mx", "10  mail.example.net.", "invalid MX record"),
    ],
)
def test_dnsx_parser_rejects_malformed_hostname_records(
    field: str, value: str, message: str
) -> None:
    records = value if field == "soa" and value and isinstance(value[0], dict) else [value]
    raw = json.dumps({"host": "example.com", field: records}).encode()
    with pytest.raises(ValueError, match=message):
        DnsxAdapter().parse_output(_process(raw), target="example.com")


def test_dnsx_parser_supports_srv_soa_and_caa_records() -> None:
    raw = json.dumps({
        "host": "example.com",
        "srv": ["srv1.example.net."],
        "soa": [{
            "name": "example.com.", "ns": "ns1.example.net.",
            "mailbox": "hostmaster.example.net.", "serial": 2026121201,
            "refresh": 7200, "retry": 3600, "expire": 1209600, "minttl": 3600,
        }],
        "caa": ["letsencrypt.org", "ca.example"],
    }).encode()
    result = DnsxAdapter().parse_output(_process(raw), target="example.com")
    assert result[0].srv == ("srv1.example.net.",)
    assert json.loads(result[0].soa[0]) == {
        "name": "example.com.", "ns": "ns1.example.net.",
        "mailbox": "hostmaster.example.net.", "serial": 2026121201,
        "refresh": 7200, "retry": 3600, "expire": 1209600, "minttl": 3600,
    }
    assert result[0].caa == ("ca.example", "letsencrypt.org")


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("srv", "bad..example.net.", "invalid SRV hostname"),
        (
            "soa",
            [{
                "name": "example.com.", "ns": "ns.example.net.",
                "mailbox": "host.example.net.", "serial": "bad",
            }],
            "invalid SOA integer",
        ),
        ("soa", ["not-an-object"], "invalid 'soa'"),
        ("caa", [42], "invalid 'caa'")
    ],
)
def test_dnsx_parser_rejects_malformed_srv_soa_and_caa(
    field: str, value: str, message: str
) -> None:
    is_soa_records = (
        field == "soa"
        and isinstance(value, list)
        and value
        and isinstance(value[0], dict)
    )
    records = value if is_soa_records else [value]
    raw = json.dumps({"host": "example.com", field: records}).encode()
    with pytest.raises(ValueError, match=message):
        DnsxAdapter().parse_output(_process(raw), target="example.com")


def test_dnsx_parser_accepts_valid_absolute_hostname_records() -> None:
    raw = json.dumps({
        "host": "example.com",
        "cname": ["edge.example.net."],
        "mx": ["0 mail.example.net."],
        "ns": ["ns1.example.net."],
    }).encode()
    result = DnsxAdapter().parse_output(_process(raw), target="example.com")
    assert result[0].cname == ("edge.example.net.",)
    assert result[0].mx == ("0 mail.example.net.",)
    assert result[0].ns == ("ns1.example.net.",)



def test_dnsx_applies_saved_record_types_and_query_limits(tmp_path) -> None:
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    capability = create_default_tool_registry().get("dnsx")
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    store.save_profile(capability, {
        "a_records": True, "aaaa_records": False, "cname_records": False,
        "mx_records": True, "ns_records": False, "txt_records": False,
        "srv_records": False, "soa_records": False, "caa_records": False,
        "retries": 3, "timeout": 8, "threads": 4, "rate_limit": 25,
    })
    command = DnsxAdapter(profile_store=store).build_command(target="example.com")
    assert "-a" in command.args and "-mx" in command.args
    assert "-aaaa" not in command.args and "-cname" not in command.args
    assert command.args[command.args.index("-retry") + 1] == "3"
    assert command.args[command.args.index("-timeout") + 1] == "8"
    assert command.args[command.args.index("-t") + 1] == "4"
    assert command.args[command.args.index("-rl") + 1] == "25"
