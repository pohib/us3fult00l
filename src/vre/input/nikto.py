"""Parser for Nikto text reports."""

import re

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_ITEM = re.compile(r"^\+\s+(.*)$")


def parse_nikto_text(text: str) -> ParseResult:
    if not text.strip():
        raise ScanParseError("Nikto input is empty")
    findings: list[Finding] = []
    host_match = re.search(r"Target IP:\s*(\S+)", text, re.IGNORECASE)
    host = host_match.group(1) if host_match else None
    for line in text.splitlines():
        match = _ITEM.match(line.strip())
        if not match:
            continue
        detail = match.group(1).strip()
        ignored_headers = (
            "target ip:",
            "target hostname:",
            "target port:",
            "server:",
            "start time:",
        )
        if not detail or detail.lower().startswith(ignored_headers):
            continue
        cves = [item.upper() for item in _CVE.findall(detail)]
        findings.append(
            Finding(
                source="nikto",
                title=detail[:300],
                description=detail,
                host=host,
                matched_at=host,
                cve_ids=list(dict.fromkeys(cves)),
                tags=["web-server-check"],
                raw={"line": line.strip()},
            )
        )
    warnings = [] if findings else ["Nikto report contains no recognizable '+' findings."]
    return ParseResult(parser="nikto_text", services=[], findings=findings, warnings=warnings)
