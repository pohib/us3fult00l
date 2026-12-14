from vre.core.models import ScanInput
from vre.input.nessus import parse_nessus_xml
from vre.input.parser import parse_scan
from vre.input.zap import parse_zap_xml


def test_parse_nessus_report_finding() -> None:
    xml = """<?xml version="1.0"?>
<NessusClientData_v2>
  <Report>
    <ReportHost name="web01.example.test">
      <HostProperties><tag name="host-ip">192.0.2.61</tag></HostProperties>
      <ReportItem port="443" svc_name="www" protocol="tcp" severity="3"
                  pluginID="12345" pluginName="Example TLS issue" pluginFamily="General">
        <description>Detected CVE-2024-55555; CWE-79</description>
        <cve>CVE-2024-55555</cve>
        <cvss3_base_score>7.5</cvss3_base_score>
        <see_also>https://nvd.nist.gov/vuln/detail/CVE-2024-55555</see_also>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>"""
    result = parse_nessus_xml(xml)
    finding = result.findings[0]
    assert finding.source == "nessus"
    assert finding.host == "192.0.2.61"
    assert finding.severity == "high"
    assert finding.cvss_score == 7.5
    assert finding.cve_ids == ["CVE-2024-55555"]
    assert finding.cwe_ids == ["CWE-79"]


def test_parse_zap_xml_alert() -> None:
    xml = """<?xml version="1.0"?>
<OWASPZAPReport version="2.12.0">
  <site name="https://app.example.test">
    <alerts>
      <alertitem>
        <pluginid>10021</pluginid>
        <alert>Content Security Policy Header Not Set</alert>
        <riskcode>2</riskcode>
        <desc>Missing header; CWE-693</desc>
        <solution>Configure a CSP header.</solution>
        <reference>https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP</reference>
        <cweid>693</cweid>
        <cveid></cveid>
        <instances><instance><uri>https://app.example.test/login</uri></instance></instances>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>"""
    result = parse_zap_xml(xml)
    finding = result.findings[0]
    assert finding.source == "owasp_zap"
    assert finding.severity == "medium"
    assert finding.matched_at == "https://app.example.test/login"
    assert finding.cwe_ids == ["CWE-693"]


def test_auto_detects_nessus_and_zap_xml() -> None:
    assert parse_scan(ScanInput(raw_text="<NessusClientData_v2/>")).parser == "nessus_xml"
    assert parse_scan(ScanInput(raw_text="<OWASPZAPReport/>")).parser == "zap_xml"
