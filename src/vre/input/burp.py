"""Parser for Burp Suite XML issue exports."""

import re

from defusedxml import ElementTree

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def _text(node, name: str) -> str:
    child = node.find(name)
    return child.text.strip() if child is not None and child.text else ""


def parse_burp_xml(text: str) -> ParseResult:
    try:
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise ScanParseError(f"Invalid Burp XML: {exc}") from exc
    if root.tag != "issues":
        raise ScanParseError("Burp XML root must be 'issues'")
    findings: list[Finding] = []
    for issue in root.findall("issue"):
        host_node = issue.find("host")
        host = (host_node.text or "").strip() if host_node is not None else ""
        path = _text(issue, "path")
        name = _text(issue, "name") or "Burp issue"
        severity = _text(issue, "severity").lower() or "unknown"
        description = _text(issue, "issueDetail") or _text(issue, "issueBackground")
        references = [
            (node.text or "").strip()
            for node in issue.findall(".//references/url")
            if (node.text or "").strip().startswith(("http://", "https://"))
        ]
        findings.append(
            Finding(
                source="burp",
                finding_id=_text(issue, "type") or None,
                title=name,
                description=description or None,
                severity=severity,
                host=host or None,
                matched_at=host + path if host else path or None,
                references=list(dict.fromkeys(references)),
                cve_ids=list(
                    dict.fromkeys(item.upper() for item in _CVE.findall(name + " " + description))
                ),
                cwe_ids=list(
                    dict.fromkeys(item.upper() for item in _CWE.findall(name + " " + description))
                ),
                tags=[_text(issue, "confidence")] if _text(issue, "confidence") else [],
                raw={
                    "serial_number": _text(issue, "serialNumber"),
                    "path": path,
                    "location": _text(issue, "location"),
                    "remediation": _text(issue, "remediationBackground"),
                },
            )
        )
    warnings = [] if findings else ["Burp XML report contains no issue elements."]
    return ParseResult(parser="burp_xml", services=[], findings=findings, warnings=warnings)
