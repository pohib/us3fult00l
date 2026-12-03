from vre.core.models import ScanInput
from vre.input.parser import parse_scan


def test_parse_masscan_json_and_auto_detect() -> None:
    raw = (
        '[{"ip":"192.0.2.10","ports":[{"port":443,"proto":"tcp",'
        '"status":"open","service":{"name":"https"}}]}]'
    )
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "masscan_json"
    assert result.services[0].host == "192.0.2.10"
    assert result.services[0].port == 443


def test_parse_whatweb_json_and_auto_detect() -> None:
    raw = (
        '[{"target":"https://example.test","plugins":{"HTTPServer":'
        '{"string":"nginx","version":["1.25.3"]}}}]'
    )
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "whatweb_json"
    assert result.findings[0].source == "whatweb"
    assert result.findings[0].host == "example.test"
    assert result.services[0].product == "HTTPServer"
    assert result.services[0].version == "1.25.3"


def test_parse_sqlmap_console_output() -> None:
    raw = (
        "sqlmap identified the following injection point(s)\n"
        "Parameter: id\nType: boolean-based blind\n"
        "back-end DBMS: PostgreSQL"
    )
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "sqlmap_text"
    assert result.findings[0].source == "sqlmap"
    assert result.findings[0].raw["parameter"] == "id"


def test_parse_openvas_xml_and_auto_detect() -> None:
    raw = (
        "<report><results><result><name>Test CVE-2024-12345</name>"
        "<host>192.0.2.5</host><port>443/tcp</port><severity>8.1</severity>"
        '<nvt oid="1.2.3"><refs><ref type="url" '
        'id="https://example.test/advisory"/></refs></nvt>'
        "</result></results></report>"
    )
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "openvas_xml"
    assert result.findings[0].severity == "high"
    assert result.findings[0].cve_ids == ["CVE-2024-12345"]
