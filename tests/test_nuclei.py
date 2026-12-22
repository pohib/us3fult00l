import json

from vre.core.models import ScanInput
from vre.input.nmap_grepable import parse_nmap_grepable
from vre.input.nuclei import parse_nuclei_json, parse_nuclei_text
from vre.input.parser import parse_scan


def test_parse_nmap_grepable_output() -> None:
    sample = (
        "# Nmap 7.95 scan initiated\n"
        "Host: 192.0.2.20 ()\tPorts: 22/open/tcp//ssh//OpenSSH 9.3p1/, "
        "443/open/tcp//https///\tIgnored State: closed (998)\n"
    )
    result = parse_nmap_grepable(sample)
    assert len(result.services) == 2
    assert result.services[0].host == "192.0.2.20"
    assert result.services[0].product == "OpenSSH 9.3p1"
    assert result.services[1].port == 443


def test_parse_nuclei_jsonl_and_extract_classification() -> None:
    row = {
        "template-id": "exposed-panel",
        "info": {
            "name": "Exposed admin panel",
            "severity": "medium",
            "description": "Panel is publicly reachable",
            "tags": ["panel", "exposure"],
            "reference": ["https://example.test/advisory"],
            "classification": {"cve-id": ["CVE-2024-12345"], "cwe-id": ["CWE-200"]},
        },
        "host": "https://192.0.2.30",
        "matched-at": "https://192.0.2.30/admin",
        "type": "http",
        "matcher-name": "status",
    }
    result = parse_nuclei_json(json.dumps(row))
    finding = result.findings[0]
    assert finding.source == "nuclei"
    assert finding.title == "Exposed admin panel"
    assert finding.severity == "medium"
    assert finding.cve_ids == ["CVE-2024-12345"]
    assert finding.cwe_ids == ["CWE-200"]
    assert finding.matched_at == "https://192.0.2.30/admin"



def test_parse_nuclei_preserves_hostname_and_extracts_target_port() -> None:
    row = {
        "template-id": "admin-panel",
        "info": {"name": "Admin panel", "severity": "medium"},
        "host": "https://app.example.test:8443",
        "ip": "192.0.2.50",
        "matched-at": "https://app.example.test:8443/admin",
        "type": "http",
    }
    finding = parse_nuclei_json(json.dumps(row)).findings[0]
    assert finding.host == "app.example.test"
    assert finding.port == 8443
    assert finding.matched_at == "https://app.example.test:8443/admin"
    assert finding.raw["ip"] == "192.0.2.50"


def test_parse_nuclei_uses_explicit_port_and_handles_invalid_port() -> None:
    explicit = {
        "template-id": "one",
        "info": {"name": "One"},
        "host": "https://example.test",
        "port": "9443",
    }
    invalid = {
        "template-id": "two",
        "info": {"name": "Two"},
        "host": "https://example.test:99999",
    }
    assert parse_nuclei_json(json.dumps(explicit)).findings[0].port == 9443
    assert parse_nuclei_json(json.dumps(invalid)).findings[0].port is None


def test_parse_nuclei_jsonl_multiple_lines() -> None:
    rows = [
        {"template-id": "one", "info": {"name": "First", "severity": "low"}, "host": "a"},
        {"template-id": "two", "info": {"name": "Second", "severity": "high"}, "host": "b"},
    ]
    result = parse_nuclei_json("\n".join(json.dumps(row) for row in rows))
    assert len(result.findings) == 2


def test_parse_nuclei_text_output() -> None:
    result = parse_nuclei_text(
        "[critical] [http] [CVE-2024-12345] https://192.0.2.40/ [exposed-service]"
    )
    assert len(result.findings) == 1
    assert result.findings[0].cve_ids == ["CVE-2024-12345"]
    assert result.findings[0].severity == "critical"


def test_auto_detects_nuclei_jsonl_and_grepable() -> None:
    nuclei = '{"template-id":"x","info":{"name":"X","severity":"info"},"host":"host"}'
    assert parse_scan(ScanInput(raw_text=nuclei)).parser == "nuclei_json"
    grepable = "# header\nHost: 192.0.2.1 ()\tPorts: 80/open/tcp//http///\n"
    assert parse_scan(ScanInput(raw_text=grepable)).parser == "nmap_grepable"

def test_auto_detects_nuclei_text_after_banner() -> None:
    raw = (
        "Nuclei v3.3.0\n"
        "[critical] [http] [CVE-2024-12345] https://192.0.2.40/ [template-id]\n"
    )
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "nuclei_text"
    assert result.findings[0].cve_ids == ["CVE-2024-12345"]


def test_nuclei_preserves_only_allowlisted_structured_security_metadata() -> None:
    result = parse_nuclei_json(json.dumps({
        "template-id": "database-transport-config",
        "info": {
            "name": "Database transport configuration",
            "severity": "medium",
            "metadata": {
                "database_tls_enabled": False,
                "password": "must-not-be-retained",
            },
        },
        "host": "db.example.test",
        "database_tls_enabled": False,
        "unrelated": "discard-me",
    }))

    raw = result.findings[0].raw
    assert raw["structured_security_metadata"] == {
        "result": {"database_tls_enabled": False},
        "template_metadata": {"database_tls_enabled": False},
    }
    assert "password" not in str(raw)
    assert "must-not-be-retained" not in str(raw)
    assert "unrelated" not in str(raw)
