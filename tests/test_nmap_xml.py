from vre.input.nmap_xml import parse_nmap_xml


def test_parse_nmap_xml() -> None:
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.15" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Example NIC"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.3p1">
          <cpe>cpe:/a:openbsd:openssh:9.3p1</cpe>
        </service>
      </port>
    </ports>
  </host>
</nmaprun>"""
    result = parse_nmap_xml(xml)
    assert len(result.services) == 1
    assert result.services[0].host == "192.0.2.15"
    assert result.services[0].product == "OpenSSH"
    assert result.services[0].cpe == ["cpe:/a:openbsd:openssh:9.3p1"]
    assert result.hosts[0].address == "192.0.2.15"
    assert result.hosts[0].status == "up"
    assert result.hosts[0].mac_address == "AA:BB:CC:DD:EE:FF"
    assert result.hosts[0].mac_vendor == "Example NIC"

def test_parse_nmap_xml_nse_script_finding() -> None:
    xml = """<nmaprun>
  <host>
    <address addr="192.0.2.25" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
        <script id="vulners"
          output="CVE-2021-23017 7.5 https://nvd.nist.gov/vuln/detail/CVE-2021-23017"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
    result = parse_nmap_xml(xml)
    assert len(result.services) == 1
    assert len(result.findings) == 1
    assert result.findings[0].source == "nmap_nse"
    assert result.findings[0].cve_ids == ["CVE-2021-23017"]
    assert result.findings[0].host == "192.0.2.25"
