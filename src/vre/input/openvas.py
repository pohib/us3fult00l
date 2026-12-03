"""Parser for Greenbone/OpenVAS XML report exports."""

import re

from defusedxml import ElementTree

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def _node_text(node, path: str) -> str:
    child = node.find(path)
    return child.text.strip() if child is not None and child.text else ""


def parse_openvas_xml(text: str) -> ParseResult:
    try:
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise ScanParseError(f"Invalid OpenVAS XML: {exc}") from exc
    result_nodes = root.findall(".//result")
    if not result_nodes and root.tag.lower() != "report":
        raise ScanParseError("XML does not look like a Greenbone/OpenVAS report")
    findings: list[Finding] = []
    for node in result_nodes:
        name = _node_text(node, "name") or "OpenVAS finding"
        host = _node_text(node, "host") or None
        port_text = _node_text(node, "port")
        nvt = node.find("nvt")
        oid = nvt.attrib.get("oid", "") if nvt is not None else ""
        description = _node_text(node, "description") or None
        severity_text = _node_text(node, "severity")
        try:
            score = float(severity_text) if severity_text else None
        except ValueError:
            score = None
        if score is None:
            severity = "unknown"
        elif score >= 9.0:
            severity = "critical"
        elif score >= 7.0:
            severity = "high"
        elif score >= 4.0:
            severity = "medium"
        elif score > 0:
            severity = "low"
        else:
            severity = "info"
        port_match = re.match(r"(\\d+)", port_text)
        port_number = int(port_match.group(1)) if port_match else None
        refs = []
        if nvt is not None:
            for ref in nvt.findall(".//ref"):
                ref_id = ref.attrib.get("id")
                if ref_id and ref.attrib.get("type") == "url":
                    refs.append(ref_id)
        cves = _CVE.findall(" ".join([name, description or "", *refs]))
        cwes = _CWE.findall(" ".join([name, description or ""]))
        findings.append(
            Finding(
                source="openvas",
                finding_id=oid or None,
                title=name,
                description=description,
                severity=severity,
                cvss_score=score,
                host=host,
                port=port_number,
                matched_at=f"{host}:{port_text}" if host and port_text else host,
                references=list(dict.fromkeys(refs)),
                cve_ids=list(dict.fromkeys(item.upper() for item in cves)),
                cwe_ids=list(dict.fromkeys(item.upper() for item in cwes)),
                raw={"port": port_text, "oid": oid, "threat": _node_text(node, "threat")},
            )
        )
    warnings = [] if findings else ["OpenVAS report contains no result elements."]
    return ParseResult(parser="openvas_xml", services=[], findings=findings, warnings=warnings)
