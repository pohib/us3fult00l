"""Conservative parser for sqlmap console/log text."""

import re
from urllib.parse import urlsplit

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_DBMS = re.compile(r"back-end DBMS\s*:\s*(.+)", re.IGNORECASE)
_PARAMETER = re.compile(r"Parameter\s*:\s*(.+)", re.IGNORECASE)
_TECHNIQUE = re.compile(r"Type\s*:\s*(.+)", re.IGNORECASE)
_TARGET = re.compile(r"target URL\s*:\s*(\S+)", re.IGNORECASE)


def parse_sqlmap_text(text: str) -> ParseResult:
    if not text.strip():
        raise ScanParseError("sqlmap input is empty")
    dbms = _DBMS.search(text)
    parameter = _PARAMETER.search(text)
    technique = _TECHNIQUE.search(text)
    target = _TARGET.search(text)
    target_url = target.group(1) if target else None
    parsed_target = urlsplit(target_url) if target_url else None
    lowered = text.lower()
    has_injection_evidence = any(
        marker in lowered
        for marker in (
            "is vulnerable",
            "sql injection",
            "injection point(s) found",
            "identified the following injection point(s)",
            "parameter appears to be",
        )
    )
    findings: list[Finding] = []
    if has_injection_evidence:
        findings.append(
            Finding(
                source="sqlmap",
                title="SQL injection candidate reported by sqlmap",
                description=(
                    "Extracted from sqlmap output. Review the original run log and "
                    "reproduce safely within the authorized scope."
                ),
                severity="high",
                host=parsed_target.hostname if parsed_target else None,
                port=parsed_target.port if parsed_target and parsed_target.port else None,
                matched_at=target_url,
                references=[],
                tags=["sql-injection"],
                raw={
                    "dbms": dbms.group(1).strip() if dbms else "",
                    "parameter": parameter.group(1).strip() if parameter else "",
                    "technique": technique.group(1).strip() if technique else "",
                },
            )
        )
    warnings = [] if findings else [
        "No explicit SQL injection result marker was recognized; raw sqlmap output "
        "was not treated as a confirmed finding."
    ]
    return ParseResult(parser="sqlmap_text", services=[], findings=findings, warnings=warnings)
