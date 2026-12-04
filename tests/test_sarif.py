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


def test_sarif_preserves_rule_metadata_and_precise_source_locations() -> None:
    document = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "CodeQL",
                "rules": [{
                    "id": "py/sql-injection",
                    "shortDescription": {"text": "Potential SQL injection"},
                    "fullDescription": {"text": "CWE-89: untrusted data reaches a query."},
                    "properties": {
                        "tags": ["security", "external/cwe/cwe-89"],
                        "security-severity": "8.1",
                    },
                }],
            }},
            "results": [{
                "ruleId": "py/sql-injection",
                "message": {"text": "User input reaches execute()."},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/db.py"},
                        "region": {
                            "startLine": 41,
                            "startColumn": 9,
                            "endLine": 41,
                            "endColumn": 32,
                            "snippet": {"text": "cursor.execute(query)"},
                        },
                    },
                }],
                "partialFingerprints": {"primaryLocationLineHash": "abc123"},
            }],
        }],
    }
    finding = parse_sarif(json.dumps(document)).findings[0]

    assert finding.cwe_ids == ["CWE-89"]
    assert "external/cwe/cwe-89" in finding.tags
    assert finding.raw["sarif_rule"]["security_severity"] == "8.1"
    assert finding.raw["sarif_locations"] == [{
        "uri": "src/db.py",
        "startLine": 41,
        "startColumn": 9,
        "endLine": 41,
        "endColumn": 32,
        "snippet": "cursor.execute(query)",
    }]
    assert finding.raw["partialFingerprints"] == {
        "primaryLocationLineHash": "abc123"
    }


def test_sarif_merges_rule_and_result_tags_without_duplicates() -> None:
    document = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Semgrep",
                "rules": [{
                    "id": "rule-1",
                    "properties": {"tags": ["security", "CWE-79"]},
                }],
            }},
            "results": [{
                "ruleId": "rule-1",
                "properties": {"tags": ["security", "xss"]},
            }],
        }],
    }
    finding = parse_sarif(json.dumps(document)).findings[0]
    assert finding.tags == ["security", "CWE-79", "xss"]
    assert finding.cwe_ids == ["CWE-79"]


def test_auto_detect_sarif() -> None:
    raw = json.dumps({"version": "2.1.0", "runs": []})
    assert parse_scan(ScanInput(raw_text=raw)).parser == "sarif"
