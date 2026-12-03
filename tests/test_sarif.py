import json

from vre.core.models import ScanInput
from vre.input.parser import parse_scan
from vre.input.sarif import parse_sarif


def test_parse_sarif_results_and_extract_cve_cwe() -> None:
    document = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.dangerous-subprocess-use",
                                "shortDescription": {"text": "Potential command injection"},
                                "helpUri": "https://example.test/rule",
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.dangerous-subprocess-use",
                        "level": "error",
                        "message": {"text": "Possible CWE-78; related CVE-2024-12345"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/app.py"}
                                }
                            }
                        ],
                        "properties": {"tags": ["security", "external/cwe/cwe-78"]},
                    }
                ],
            }
        ],
    }
    result = parse_sarif(json.dumps(document))
    finding = result.findings[0]
    assert finding.source == "semgrep"
    assert finding.title == "Potential command injection"
    assert finding.matched_at == "src/app.py"
    assert finding.cve_ids == ["CVE-2024-12345"]
    assert finding.cwe_ids == ["CWE-78"]


def test_auto_detect_sarif() -> None:
    raw = json.dumps({"version": "2.1.0", "runs": []})
    assert parse_scan(ScanInput(raw_text=raw)).parser == "sarif"
