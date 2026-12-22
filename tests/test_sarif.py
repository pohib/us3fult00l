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


def test_sarif_preserves_bounded_code_flow_locations_and_roles() -> None:
    document = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/path-injection"}]}},
            "results": [{
                "ruleId": "py/path-injection",
                "message": {"text": "Untrusted input reaches a command sink."},
                "codeFlows": [{
                    "message": {"text": "Request-to-sink path"},
                    "threadFlows": [{
                        "locations": [
                            {
                                "location": {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/views.py"},
                                        "region": {"startLine": 12, "startColumn": 8},
                                    }
                                },
                                "message": {"text": "Source: request parameter"},
                                "executionOrder": 0,
                                "kinds": ["source"],
                            },
                            {
                                "location": {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/commands.py"},
                                        "region": {"startLine": 48, "startColumn": 5},
                                    }
                                },
                                "message": {"text": "Sink: subprocess call"},
                                "executionOrder": 1,
                                "importance": "essential",
                                "kinds": ["sink"],
                            },
                        ]
                    }]
                }],
            }],
        }],
    }

    finding = parse_sarif(json.dumps(document)).findings[0]
    assert finding.raw["sarif_code_flows"] == [{
        "message": "Request-to-sink path",
        "thread_flows": [{
            "locations": [
                {
                    "location": {
                        "uri": "src/views.py",
                        "startLine": 12,
                        "startColumn": 8,
                    },
                    "message": "Source: request parameter",
                    "executionOrder": 0,
                    "kinds": ["source"],
                },
                {
                    "location": {
                        "uri": "src/commands.py",
                        "startLine": 48,
                        "startColumn": 5,
                    },
                    "message": "Sink: subprocess call",
                    "executionOrder": 1,
                    "importance": "essential",
                    "kinds": ["sink"],
                },
            ]
        }],
    }]


def test_sarif_ignores_malformed_code_flow_entries() -> None:
    document = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Semgrep", "rules": [{"id": "rule-1"}]}},
            "results": [{
                "ruleId": "rule-1",
                "codeFlows": [None, "invalid", {"threadFlows": [None, {"locations": [None]}]}],
            }],
        }],
    }
    finding = parse_sarif(json.dumps(document)).findings[0]
    assert "sarif_code_flows" not in finding.raw



def test_sarif_code_flow_extraction_enforces_collection_limits() -> None:
    physical_location = {
        "physicalLocation": {
            "artifactLocation": {"uri": "src/app.py"},
            "region": {"startLine": 1},
        }
    }
    location = {"location": physical_location}
    thread_flow = {"locations": [location for _ in range(101)]}
    code_flow = {"threadFlows": [thread_flow for _ in range(11)]}
    document = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "rule-1"}]}},
            "results": [{
                "ruleId": "rule-1",
                "codeFlows": [code_flow for _ in range(11)],
            }],
        }],
    }

    finding = parse_sarif(json.dumps(document)).findings[0]
    flows = finding.raw["sarif_code_flows"]
    assert len(flows) == 10
    assert len(flows[0]["thread_flows"]) == 10
    assert len(flows[0]["thread_flows"][0]["locations"]) == 100


def test_sarif_preserves_allowlisted_security_properties_without_secrets() -> None:
    document = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Prowler",
                "rules": [{
                    "id": "cloud.storage.public",
                    "properties": {
                        "public_access": True,
                        "access_key": "must-not-be-retained",
                    },
                }],
            }},
            "results": [{
                "ruleId": "cloud.storage.public",
                "properties": {
                    "anonymous_access": True,
                    "account_password": "must-not-be-retained",
                },
            }],
        }],
    }

    finding = parse_sarif(json.dumps(document)).findings[0]
    assert finding.raw["structured_security_metadata"] == {
        "result_properties": {"anonymous_access": True},
        "rule_properties": {"public_access": True},
    }
    assert "must-not-be-retained" not in str(finding.raw)
