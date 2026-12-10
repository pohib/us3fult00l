"""Parser for OWASP ZAP XML report exports."""

import re

from defusedxml import ElementTree

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def _value(node, path: str) -> str | None:
    child = node.find(path)
    return child.text.strip() if child is not None and child.text else None


def parse_zap_xml(text: str) -> ParseResult:
    try:
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise ScanParseError(f"Invalid OWASP ZAP XML: {exc}") from exc
    if root.tag != "OWASPZAPReport":
        raise ScanParseError("XML root is not OWASPZAPReport")

    findings: list[Finding] = []
    for site in root.findall("site"):
        host = site.attrib.get("name", "unknown")
        for alert in site.findall("./alerts/alertitem"):
            title = _value(alert, "alert") or "OWASP ZAP finding"
            description = _value(alert, "desc")
            solution = _value(alert, "solution")
            if solution:
                description = f"{description or ''}\nSolution: {solution}".strip()
            uri = _value(alert, "./instances/instance/uri")
            cve_id = _value(alert, "cveid") or ""
            cwe_id = _value(alert, "cweid") or ""
            reference_text = _value(alert, "reference") or ""
            references = _URL.findall(reference_text)
            references.extend(_URL.findall(description or ""))
            risk_code = _value(alert, "riskcode") or "0"
            plugin_id = _value(alert, "pluginid")
            cve_ids = list(
                dict.fromkeys(item.upper() for item in _CVE.findall(cve_id + " " + reference_text))
            )
            cwe_text = cwe_id + " " + description_text(alert)
            if cwe_id.isdigit():
                cwe_text += " CWE-" + cwe_id
            cwe_ids = list(dict.fromkeys(item.upper() for item in _CWE.findall(cwe_text)))
            findings.append(
                Finding(
                    source="owasp_zap",
                    finding_id=plugin_id,
                    title=title,
                    description=description,
                    severity=_RISK.get(risk_code, "unknown"),
                    host=host,
                    matched_at=uri or host,
                    references=list(dict.fromkeys(references)),
                    cve_ids=cve_ids,
                    cwe_ids=cwe_ids,
                    raw={
                        "plugin_id": plugin_id or "",
                        "alert_ref": _value(alert, "alertRef") or "",
                        "risk_code": risk_code,
                    },
                )
            )
    warnings = [] if findings else ["OWASP ZAP report contains no alert items."]
    return ParseResult(parser="zap_xml", services=[], findings=findings, warnings=warnings)


def description_text(node) -> str:
    return " ".join(
        child.text.strip()
        for child in node.iter()
        if child.text and child.text.strip()
    )
