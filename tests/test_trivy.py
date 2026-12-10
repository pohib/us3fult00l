import json

from vre.core.models import ScanInput
from vre.input.parser import parse_scan
from vre.input.trivy import parse_trivy_json


def test_parse_trivy_json_vulnerability() -> None:
    document = {
        "SchemaVersion": 2,
        "ArtifactName": "app-image",
        "Results": [
            {
                "Target": "alpine:3.18",
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-12345",
                        "PkgName": "libcrypto3",
                        "InstalledVersion": "3.1.4-r0",
                        "FixedVersion": "3.1.4-r1",
                        "Severity": "HIGH",
                        "Title": "Example OpenSSL issue",
                        "Description": "Test vulnerability",
                        "References": [
                            "https://nvd.nist.gov/vuln/detail/CVE-2024-12345"
                        ],
                    }
                ],
            }
        ],
    }
    result = parse_trivy_json(json.dumps(document))
    finding = result.findings[0]
    assert finding.source == "trivy"
    assert finding.cve_ids == ["CVE-2024-12345"]
    assert finding.severity == "high"
    assert finding.raw["package"] == "libcrypto3"
    assert finding.raw["fixed_version"] == "3.1.4-r1"


def test_auto_detect_trivy_json() -> None:
    raw = json.dumps({"SchemaVersion": 2, "Results": []})
    assert parse_scan(ScanInput(raw_text=raw)).parser == "trivy_json"
