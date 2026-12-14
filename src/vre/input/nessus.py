"""Parser for Nessus .nessus XML exports."""

import re

from defusedxml import ElementTree

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_SEVERITY = {
    "0": "info",
    "1": "low",
    "2": "medium",
    "3": "high",
    "4": "critical",
}


def _text(node, path: str) -> str | None:
    child = node.find(path)
    return child.text.strip() if child is not None and child.text else None


def parse_nessus_xml(text: str) -> ParseResult:
    try:
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise ScanParseError(f"Invalid Nessus XML: {exc}") from exc
    if root.tag != "NessusClientData_v2":
        raise ScanParseError("XML root is not NessusClientData_v2")

    findings: list[Finding] = []
    for host_node in root.findall(".//ReportHost"):
        host = host_node.attrib.get("name", "unknown")
        host_ip = next(
            (
                tag.text
                for tag in host_node.findall("./HostProperties/tag")
                if tag.attrib.get("name") == "host-ip" and tag.text
            ),
            host,
        )
        for item in host_node.findall("ReportItem"):
            title = item.attrib.get("pluginName", "Nessus finding")
            plugin_id = item.attrib.get("pluginID")
            port = item.attrib.get("port")
            protocol = item.attrib.get("protocol", "tcp")
            description = _text(item, "description")
            cves = []
            for cve_node in item.findall("cve"):
                cves.extend(_CVE.findall(cve_node.text or ""))
            cves.extend(_CVE.findall(description or ""))
            cwes = _CWE.findall(description or "")
            references = [
                node.text.strip()
                for node in item.findall("see_also")
                if node.text and node.text.strip().startswith(("http://", "https://"))
            ]
            score_text = _text(item, "cvss3_base_score") or _text(item, "cvss_base_score")
            try:
                cvss_score = float(score_text) if score_text else None
            except ValueError:
                cvss_score = None
            location = f"{host_ip}:{port}/{protocol}" if port and port != "0" else host_ip
            try:
                port_number = int(port) if port and port != "0" else None
            except ValueError:
                port_number = None
            findings.append(
                Finding(
                    source="nessus",
                    finding_id=plugin_id,
                    title=title,
                    description=description,
                    severity=_SEVERITY.get(item.attrib.get("severity", ""), "unknown"),
                    cvss_score=cvss_score,
                    host=host_ip,
                    port=port_number,
                    matched_at=location,
                    tags=(
                        [item.attrib.get("pluginFamily", "")]
                        if item.attrib.get("pluginFamily")
                        else []
                    ),
                    references=list(dict.fromkeys(references)),
                    cve_ids=list(dict.fromkeys(cve.upper() for cve in cves)),
                    cwe_ids=list(dict.fromkeys(cwe.upper() for cwe in cwes)),
                    raw={
                        "plugin_id": plugin_id or "",
                        "plugin_family": item.attrib.get("pluginFamily", ""),
                        "port": port or "",
                        "protocol": protocol,
                    },
                )
            )
    warnings = [] if findings else ["Nessus report contains no ReportItem findings."]
    return ParseResult(parser="nessus_xml", services=[], findings=findings, warnings=warnings)
