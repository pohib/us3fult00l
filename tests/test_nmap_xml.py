from vre.input.nmap_xml import parse_nmap_xml


def test_parse_nmap_xml() -> None:
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.15" addrtype="ipv4"/>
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
