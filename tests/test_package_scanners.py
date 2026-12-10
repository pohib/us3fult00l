from vre.core.models import ScanInput
from vre.input.parser import parse_scan


def test_parse_grype_json_and_auto_detect() -> None:
    raw = """{
      "matches": [{
        "vulnerability": {
          "id": "CVE-2024-11111",
          "severity": "High",
          "description": "A test vulnerability",
          "cvss": [{"metrics": {"baseScore": 8.1}}],
          "fix": {"versions": ["2.0.1"]}
        },
        "artifact": {"name": "sample-lib", "version": "1.0.0", "type": "npm"}
      }]
    }"""
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "grype_json"
    assert result.findings[0].cve_ids == ["CVE-2024-11111"]
    assert result.findings[0].cvss_score == 8.1
    assert result.findings[0].raw["fixed_versions"] == ["2.0.1"]


def test_parse_osv_scanner_json_and_auto_detect() -> None:
    raw = """{
      "results": [{
        "packages": [{
          "package": {"name": "example", "version": "1.2.0", "ecosystem": "PyPI"},
          "vulnerabilities": [{
            "id": "GHSA-abcd-1234",
            "aliases": ["CVE-2024-22222"],
            "summary": "Example advisory",
            "database_specific": {"severity": "HIGH"}
          }]
        }]
      }]
    }"""
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "osv_scanner_json"
    assert result.findings[0].cve_ids == ["CVE-2024-22222"]
    assert result.findings[0].severity == "high"
