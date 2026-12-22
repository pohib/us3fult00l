"""SARIF 2.1.0 parser for static analysis and security scanner results."""

import re
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult
from vre.core.structured_evidence import extract_structured_security_metadata

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def _as_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("text"), str):
        return value["text"]
    return None


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _location_context(location: Any) -> dict[str, Any] | None:
    if not isinstance(location, dict):
        return None
    physical = location.get("physicalLocation")
    if not isinstance(physical, dict):
        return None
    artifact = physical.get("artifactLocation")
    region = physical.get("region")
    context: dict[str, Any] = {}
    if isinstance(artifact, dict) and isinstance(artifact.get("uri"), str):
        context["uri"] = artifact["uri"]
    if isinstance(region, dict):
        for key in ("startLine", "startColumn", "endLine", "endColumn"):
            value = region.get(key)
            if isinstance(value, int) and value >= 0:
                context[key] = value
        snippet = region.get("snippet")
        snippet_text = _as_text(snippet)
        if snippet_text:
            context["snippet"] = snippet_text[:2000]
    return context or None


def _code_flow_contexts(value: Any) -> list[dict[str, Any]]:
    """Extract bounded SARIF code-flow paths without copying arbitrary state."""
    if not isinstance(value, list):
        return []

    flows: list[dict[str, Any]] = []
    for code_flow in value[:10]:
        if not isinstance(code_flow, dict):
            continue
        flow: dict[str, Any] = {}
        flow_message = _as_text(code_flow.get("message"))
        if flow_message:
            flow["message"] = flow_message[:1000]

        thread_flows: list[dict[str, Any]] = []
        raw_thread_flows = code_flow.get("threadFlows")
        if isinstance(raw_thread_flows, list):
            for thread_flow in raw_thread_flows[:10]:
                if not isinstance(thread_flow, dict):
                    continue
                locations: list[dict[str, Any]] = []
                raw_locations = thread_flow.get("locations")
                if isinstance(raw_locations, list):
                    for item in raw_locations[:100]:
                        if not isinstance(item, dict):
                            continue
                        location = item.get("location")
                        location_context = _location_context(location)
                        if location_context is None:
                            continue

                        record: dict[str, Any] = {"location": location_context}
                        message = _as_text(item.get("message"))
                        if message:
                            record["message"] = message[:1000]
                        for key in ("executionOrder", "nestingLevel"):
                            number = item.get(key)
                            if isinstance(number, int) and number >= 0:
                                record[key] = number
                        importance = item.get("importance")
                        if isinstance(importance, str):
                            record["importance"] = importance[:64]
                        kinds = _strings(item.get("kinds"))
                        if kinds:
                            record["kinds"] = kinds[:20]
                        locations.append(record)
                if locations:
                    thread_flows.append({"locations": locations})
        if thread_flows:
            flow["thread_flows"] = thread_flows
        if flow:
            flows.append(flow)
    return flows


def parse_sarif(text: str) -> ParseResult:
    """Parse SARIF 2.1.0 while retaining rule and source-location provenance."""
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
            full_description = _as_text(rule.get("fullDescription"))
            title = short_description or rule_id
            locations = result.get("locations", [])
            first_location = locations[0] if locations and isinstance(locations[0], dict) else None
            location_context = _location_context(first_location)
            artifact = location_context.get("uri") if location_context else None
            level = str(result.get("level") or "warning").lower()

            result_properties = result.get("properties", {})
            rule_properties = rule.get("properties", {})
            result_properties = result_properties if isinstance(result_properties, dict) else {}
            rule_properties = rule_properties if isinstance(rule_properties, dict) else {}
            tags = list(dict.fromkeys(
                _strings(rule_properties.get("tags")) + _strings(result_properties.get("tags"))
            ))
            security_severity = (
                result_properties.get("security-severity")
                or rule_properties.get("security-severity")
            )
            text_blob = " ".join(
                (rule_id, title, full_description or "", message, " ".join(tags))
            )
            cve_ids = list(dict.fromkeys(item.upper() for item in _CVE.findall(text_blob)))
            cwe_ids = list(dict.fromkeys(item.upper() for item in _CWE.findall(text_blob)))
            references = []
            help_uri = rule.get("helpUri")
            if isinstance(help_uri, str):
                references.append(help_uri)

            raw: dict[str, Any] = {
                "level": level,
                "sarif_rule": {
                    "id": rule_id,
                    "short_description": title,
                    "full_description": full_description,
                    "security_severity": security_severity,
                    "tags": tags,
                },
                "sarif_locations": [
                    context for item in locations
                    if (context := _location_context(item)) is not None
                ][:20],
            }
            for key in ("fingerprints", "partialFingerprints"):
                value = result.get(key)
                if isinstance(value, dict):
                    raw[key] = {
                        str(name): item[:512]
                        for name, item in list(value.items())[:20]
                        if isinstance(name, str) and isinstance(item, str)
                    }
            structured_metadata = extract_structured_security_metadata({
                "result_properties": result_properties,
                "rule_properties": rule_properties,
            })
            if structured_metadata:
                raw["structured_security_metadata"] = structured_metadata

            related = result.get("relatedLocations")
            if isinstance(related, list):
                raw["sarif_related_locations"] = [
                    context for item in related
                    if (context := _location_context(item)) is not None
                ][:20]
            code_flows = _code_flow_contexts(result.get("codeFlows"))
            if code_flows:
                raw["sarif_code_flows"] = code_flows

            findings.append(
                Finding(
                    source=tool_name.lower().replace(" ", "_"),
                    finding_id=rule_id,
                    title=title,
                    description=message or full_description,
                    severity=level,
                    matched_at=str(artifact) if artifact else None,
                    template_id=rule_id,
                    tags=tags,
                    references=references,
                    cve_ids=cve_ids,
                    cwe_ids=cwe_ids,
                    raw=raw,
                )
            )
    warnings = [] if findings else ["SARIF document contains no result entries."]
    return ParseResult(parser="sarif", services=[], findings=findings, warnings=warnings)
