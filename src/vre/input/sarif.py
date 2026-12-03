"""SARIF 2.1.0 parser for static analysis and security scanner results."""

import re
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def _as_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        return value["text"]
    return None


def parse_sarif(text: str) -> ParseResult:
    """Parse SARIF 2.1.0 output (Semgrep, CodeQL, Trivy and compatible tools)."""
    import json

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid SARIF JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list):
        raise ScanParseError("SARIF document must contain a 'runs' array")

    findings: list[Finding] = []
    for run in payload["runs"]:
        if not isinstance(run, dict):
            continue
        tool = run.get("tool", {}).get("driver", {})
        tool_name = str(tool.get("name") or "SARIF")
        rules = {
            rule.get("id"): rule
            for rule in tool.get("rules", [])
            if isinstance(rule, dict) and rule.get("id")
        }
        for result in run.get("results", []):
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "unknown-rule")
            rule = rules.get(rule_id, {})
            message = _as_text(result.get("message")) or ""
            short_description = _as_text(rule.get("shortDescription"))
            title = short_description or rule_id
            locations = result.get("locations", [])
            artifact = None
            if locations and isinstance(locations[0], dict):
                physical = locations[0].get("physicalLocation", {})
                artifact = physical.get("artifactLocation", {}).get("uri")
            level = str(result.get("level") or "warning").lower()
            properties = result.get("properties", {})
            tags = properties.get("tags", []) if isinstance(properties, dict) else []
            text_blob = " ".join((rule_id, title, message, str(tags)))
            cve_ids = list(dict.fromkeys(item.upper() for item in _CVE.findall(text_blob)))
            cwe_ids = list(dict.fromkeys(item.upper() for item in _CWE.findall(text_blob)))
            references = []
            help_uri = rule.get("helpUri")
            if isinstance(help_uri, str):
                references.append(help_uri)
            findings.append(
                Finding(
                    source=tool_name.lower().replace(" ", "_"),
                    finding_id=rule_id,
                    title=title,
                    description=message or None,
                    severity=level,
                    matched_at=str(artifact) if artifact else None,
                    template_id=rule_id,
                    tags=[str(tag) for tag in tags if isinstance(tag, str)],
                    references=references,
                    cve_ids=cve_ids,
                    cwe_ids=cwe_ids,
                    raw={"level": level},
                )
            )
    warnings = [] if findings else ["SARIF document contains no result entries."]
    return ParseResult(parser="sarif", services=[], findings=findings, warnings=warnings)
