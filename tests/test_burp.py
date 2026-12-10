from vre.core.models import ScanInput
from vre.input.parser import parse_scan


def test_parse_burp_xml_and_auto_detect() -> None:
    raw = """<?xml version="1.0"?>
<issues burpVersion="2026.1">
  <issue>
    <serialNumber>42</serialNumber>
    <type>10410</type>
    <name>Cookie without HttpOnly flag</name>
    <host ip="192.0.2.10">https://example.test</host>
    <path>/login</path>
    <severity>Low</severity>
    <confidence>Certain</confidence>
    <issueBackground>Cookie lacks a security attribute. See CVE-2024-33333.</issueBackground>
    <remediationBackground>Set HttpOnly.</remediationBackground>
    <references><url>https://owasp.org/</url></references>
  </issue>
</issues>"""
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "burp_xml"
    assert result.findings[0].source == "burp"
    assert result.findings[0].matched_at == "https://example.test/login"
    assert result.findings[0].severity == "low"
    assert result.findings[0].cve_ids == ["CVE-2024-33333"]
