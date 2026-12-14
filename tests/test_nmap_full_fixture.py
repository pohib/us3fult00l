from pathlib import Path

from vre.input.nmap_text import parse_nmap_text


def test_parse_full_user_supplied_nmap_scan() -> None:
    fixture = Path(__file__).parent / "fixtures" / "nmap_full_normal.txt"
    result = parse_nmap_text(fixture.read_text(encoding="utf-8"))

    assert len(result.services) == 9
    by_port = {service.port: service for service in result.services}
    assert by_port[902].product == "VMware Authentication Daemon"
    assert by_port[902].version == "1.10"
    assert by_port[912].version == "1.0"
    assert by_port[5040].service == "unknown"
    assert by_port[9012].product == "WebSocket++"
    assert by_port[9012].version == "0.8.1"
    assert by_port[9013].version == "0.8.1"
    assert by_port[11434].product == "Golang net/http server"
    assert "AnyDesk Client" in by_port[7070].identity_hints
    assert "Ollama" in by_port[11434].identity_hints
    assert len(result.hosts) == 1
    assert result.hosts[0].address == "192.168.1.103"
    assert result.hosts[0].latency_ms == 0.37
    assert result.hosts[0].mac_vendor == "Giga-byte Technology"
    certificates = [
        finding for finding in result.findings if finding.finding_id == "ssl-cert"
    ]
    assert certificates[0].raw["certificate"]["subject"] == "commonName=AnyDesk Client"
    assert certificates[0].raw["certificate"]["not_valid_after"] == "2076-02-15T14:38:29"

    script_ids = {finding.finding_id for finding in result.findings}
    assert {"ssl-cert", "ssl-date", "fingerprint-strings", "http-title"} <= script_ids
    assert "GetRequest" not in script_ids
    assert "Keep-Alive" not in script_ids
    assert "Content-Length" not in script_ids
    fingerprints = [
        finding for finding in result.findings
        if finding.source == "nmap_service_fingerprint"
    ]
    assert {finding.port for finding in fingerprints} == {9993, 11434}
    assert any("Ollama is running" in (finding.description or "") for finding in fingerprints)
