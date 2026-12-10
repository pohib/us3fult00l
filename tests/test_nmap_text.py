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
    assert result.findings[0].references == [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
    ]



def test_parse_full_nmap_output_host_metadata_and_unknown_fingerprints() -> None:
    sample = """Starting Nmap 7.99
Nmap scan report for 192.0.2.10
Host is up (0.00037s latency).
PORT      STATE  SERVICE         VERSION
902/tcp   open   ssl/vmware-auth VMware Authentication Daemon 1.10 (Uses VNC, SOAP)
5040/tcp  open   unknown
7070/tcp  open   ssl/realserver?
| ssl-cert: Subject: commonName=AnyDesk Client
| Not valid before: 2026-02-27T14:38:29
|_Not valid after:  2076-02-15T14:38:29
11434/tcp open   http Golang net/http server
|_http-title: Site doesn't have a title (text/plain; charset=utf-8).
2 services unrecognized despite returning data.
==============NEXT SERVICE FINGERPRINT (SUBMIT INDIVIDUALLY)==============
SF-Port9993-TCP:V=7.99%I=7%D=12/4%Time=6B11C3B6%P=x86_64-pc-linux-gnu%r(
SF:GetRequest,70,"HTTP/1.1 401 Unauthorized")
SF:Content-Length: 2
SF-Port11434-TCP:V=7.99%I=7%D=12/4%Time=6B11C3B2%r(GetRequest,86,"HTTP/1.0 200 OK")
MAC Address: B4:2E:99:DA:4C:B8 (Giga-byte Technology)
OS details: Microsoft Windows 10
Network Distance: 1 hop
Nmap done: 1 IP address (1 host up) scanned
"""
    result = parse_nmap_text(sample)

    assert len(result.services) == 4
    assert result.services[0].state == "open"
    assert result.services[0].version == "1.10"
    assert len(result.hosts) == 1
    assert result.hosts[0].status == "up"
    assert result.hosts[0].latency_ms == 0.37
    assert result.hosts[0].mac_address == "B4:2E:99:DA:4C:B8"
    assert result.hosts[0].mac_vendor == "Giga-byte Technology"
    assert result.hosts[0].os_matches == ["Microsoft Windows 10"]
    assert result.hosts[0].network_distance == "1 hop"
    fingerprints = [
        item for item in result.findings
        if item.source == "nmap_service_fingerprint"
    ]
    assert [item.port for item in fingerprints] == [9993, 11434]
    assert "401 Unauthorized" in fingerprints[0].description


def test_parse_nmap_preserves_non_open_port_states() -> None:
    result = parse_nmap_text(
        "Nmap scan report for 192.0.2.20\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp filtered ssh\n"
        "80/tcp closed http"
    )
    assert [item.state for item in result.services] == ["filtered", "closed"]
