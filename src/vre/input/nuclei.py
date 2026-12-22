"""Parsers for ProjectDiscovery Nuclei output formats."""

import json
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult
from vre.core.structured_evidence import extract_structured_security_metadata

_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE_PATTERN = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_TEXT_LINE = re.compile(
    r"^\[(?P<severity>[^\]]+)\]\s+\[(?P<protocol>[^\]]+)\]"
    r"(?:\s+\[(?P<id>[^\]]+)\])?\s+(?P<target>\S+)"
    r"(?:\s+\[(?P<template>[^\]]+)\])?\s*$",
    re.IGNORECASE,
)


def _strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return []


def _finding_from_json(row: dict[str, Any]) -> Finding:
    info = row.get("info") if isinstance(row.get("info"), dict) else {}
    classification = (
        info.get("classification")
        if isinstance(info.get("classification"), dict)
        else {}
    )
    references = _strings(info.get("reference"))
    cve_ids = _strings(classification.get("cve-id"))
    cwe_ids = _strings(classification.get("cwe-id"))
    combined = " ".join([str(row.get("template-id", "")), *cve_ids, *cwe_ids])
    cve_ids.extend(match.upper() for match in _CVE_PATTERN.findall(combined))
    cwe_ids.extend(match.upper() for match in _CWE_PATTERN.findall(combined))
    cve_ids = list(dict.fromkeys(item.upper() for item in cve_ids))
    cwe_ids = list(dict.fromkeys(item.upper() for item in cwe_ids))

    title = str(info.get("name") or row.get("template-id") or "Nuclei finding")
    matched_at = row.get("matched-at") or row.get("matched")
    host_value = row.get("host") or matched_at
    host = str(host_value) if host_value else None
    parsed_url = None
    if host:
        try:
            parsed_url = urlsplit(host if "://" in host else f"//{host}")
            host = parsed_url.hostname or host
        except ValueError:
            pass
    port_value = row.get("port")
    if port_value is None and parsed_url is not None:
        try:
            port_value = parsed_url.port
        except ValueError:
            port_value = None
    try:
        port = int(port_value) if port_value is not None else None
    except (TypeError, ValueError):
        port = None
    if port is not None and not 1 <= port <= 65535:
        port = None
    raw = {
        key: row[key]
        for key in (
            "type", "port", "url", "matched-at", "matcher-name", "timestamp",
            "ip", "scheme",
        )
        if key in row and isinstance(row[key], (str, int, float, bool))
    }
    structured_metadata = extract_structured_security_metadata({
        "result": {
            key: value for key, value in row.items() if key != "info"
        },
        "template_metadata": info.get("metadata", {}),
    })
    if structured_metadata:
        raw["structured_security_metadata"] = structured_metadata

    return Finding(
        source="nuclei",
        finding_id=str(row.get("template-id")) if row.get("template-id") else None,
        title=title,
        description=str(info["description"]) if info.get("description") else None,
        severity=str(info["severity"]).lower() if info.get("severity") else None,
        host=host,
        port=port,
        matched_at=str(matched_at) if matched_at else None,
        template_id=str(row["template-id"]) if row.get("template-id") else None,
        matcher_name=str(row["matcher-name"]) if row.get("matcher-name") else None,
        tags=[tag.lower() for tag in _strings(info.get("tags"))],
        references=references,
        cve_ids=cve_ids,
        cwe_ids=cwe_ids,
        raw=raw,
    )


def _json_rows(text: str) -> Iterator[dict[str, Any]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ScanParseError(
                    f"Invalid Nuclei JSONL at line {line_number}: {exc.msg}"
                ) from exc
            if isinstance(row, dict):
                yield row
            else:
                raise ScanParseError(
                    f"Nuclei JSONL line {line_number} is not an object"
                ) from None
        return

    if isinstance(payload, dict):
        yield payload
    elif isinstance(payload, list):
        for row in payload:
            if not isinstance(row, dict):
                raise ScanParseError("Nuclei JSON array must contain objects only")
            yield row
    else:
        raise ScanParseError("Nuclei JSON input must be an object or array")


def parse_nuclei_json(text: str) -> ParseResult:
    findings = [_finding_from_json(row) for row in _json_rows(text)]
    warnings = [] if findings else ["Nuclei output contains no findings."]
    return ParseResult(parser="nuclei_json", services=[], findings=findings, warnings=warnings)


def parse_nuclei_text(text: str) -> ParseResult:
    findings: list[Finding] = []
    for line in text.splitlines():
        match = _TEXT_LINE.match(line.strip())
        if not match:
            continue
        groups = match.groupdict()
        identifier = groups.get("id")
        cve_ids = [item.upper() for item in _CVE_PATTERN.findall(identifier or "")]
        findings.append(
            Finding(
                source="nuclei",
                finding_id=groups.get("template"),
                title=identifier or groups.get("template") or "Nuclei finding",
                severity=groups["severity"].lower(),
                host=groups["target"],
                matched_at=groups["target"],
                template_id=groups.get("template"),
                cve_ids=cve_ids,
                raw={"protocol": groups["protocol"]},
            )
        )
    warnings = [] if findings else [
        "No recognized Nuclei text findings; use -jsonl for lossless parsing."
    ]
    return ParseResult(parser="nuclei_text", services=[], findings=findings, warnings=warnings)
