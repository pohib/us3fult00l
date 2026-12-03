from vre.input.nmap_text import parse_nmap_text


def test_parse_nmap_version_output() -> None:
    sample = """Starting Nmap 7.95
Nmap scan report for 192.0.2.10
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.11
80/tcp open  http    Apache httpd 2.4.41 ((Ubuntu))
Nmap done: 1 IP address (1 host up) scanned
"""
    result = parse_nmap_text(sample)
    assert len(result.services) == 2
    assert result.services[0].host == "192.0.2.10"
    assert result.services[0].port == 22
    assert result.services[0].service == "ssh"
    assert result.services[0].product == "OpenSSH"
    assert result.services[0].version == "8.2p1"
    assert result.services[0].extra_info == "Ubuntu 4ubuntu0.11"
    assert result.services[1].product == "Apache httpd"
    assert result.services[1].version == "2.4.41"
    assert result.services[1].extra_info == "((Ubuntu))"


def test_parse_nmap_without_version() -> None:
    result = parse_nmap_text("Nmap scan report for 192.0.2.5\n22/tcp open ssh")
    assert len(result.services) == 1
    assert result.services[0].version is None

def test_parse_nmap_text_nse_script_finding() -> None:
    sample = """Nmap scan report for 192.0.2.55
PORT   STATE SERVICE VERSION
443/tcp open  https  nginx 1.18.0
| vulners:
|   CVE-2021-23017 7.5 https://nvd.nist.gov/vuln/detail/CVE-2021-23017
|_  CWE-787
"""
    result = parse_nmap_text(sample)
    assert len(result.services) == 1
    assert len(result.findings) == 1
    assert result.findings[0].finding_id == "vulners"
    assert result.findings[0].cve_ids == ["CVE-2021-23017"]
    assert result.findings[0].cwe_ids == ["CWE-787"]
