import json
from datetime import UTC,datetime,timedelta
import pytest
from vre.tools.adapter import ProcessResult
from vre.tools.dnsx import DnsxAdapter

def proc(data):
    now=datetime.now(UTC)
    return ProcessResult(exit_code=0,stdout=data,stderr=b"",started_at=now,finished_at=now+timedelta(milliseconds=1),duration_seconds=.001)

def test_dnsx_command_is_bounded():
    cmd=DnsxAdapter().build_command(target="Example.COM.")
    assert cmd.target=="example.com" and cmd.stdin_data==b"example.com\n"
    assert "-w" not in cmd.args and "-recon" not in cmd.args

@pytest.mark.parametrize("target",["*.example.com","https://example.com","192.0.2.1","192.0.2.0/24","bad..example.com"])
def test_dnsx_rejects_non_domain_targets(target):
    with pytest.raises(ValueError):DnsxAdapter.normalize_target(target)

def test_dnsx_parser_normalizes_and_filters_records():
    raw=b"\n".join([json.dumps({"host":"example.com","a":["192.0.2.9","192.0.2.8","bad"],"aaaa":["2001:db8::9"],"mx":["10 mail.example.com."]}).encode(),b'{"host":"other.invalid","a":["203.0.113.1"]}'])
    result=DnsxAdapter().parse_output(proc(raw),target="example.com")
    assert len(result)==1 and result[0].a==("192.0.2.8","192.0.2.9")
    assert result[0].aaaa==("2001:db8::9",) and result[0].mx==("10 mail.example.com.",)

def test_dnsx_parser_rejects_malformed_data():
    with pytest.raises(ValueError,match="JSONL"):DnsxAdapter().parse_output(proc(b"{bad"),target="example.com")
    with pytest.raises(ValueError,match="invalid 'a'"):DnsxAdapter().parse_output(proc(b'{"host":"example.com","a":[42]}'),target="example.com")
