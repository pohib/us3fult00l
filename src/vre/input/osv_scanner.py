"""Parser for OSV-Scanner JSON results."""

import json
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE_PREFIX = "CVE-"


def parse_osv_scanner_json(text: str) -> ParseResult:
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid OSV-Scanner JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ScanParseError("OSV-Scanner JSON must contain a 'results' array")
    findings: list[Finding] = []
    for result in payload["results"]:
        if not isinstance(result, dict):
            continue
        for package_record in result.get("packages") or []:
            if not isinstance(package_record, dict):
                continue
            package = package_record.get("package") or {}
            if not isinstance(package, dict):
                package = {}
            name = str(package.get("name") or "unknown package")
            version = str(package.get("version") or "")
            for vulnerability in package_record.get("vulnerabilities") or []:
                if not isinstance(vulnerability, dict):
                    continue
                vuln_id = str(vulnerability.get("id") or "unknown")
                aliases = vulnerability.get("aliases") or []
                cves = [
                    str(alias).upper()
                    for alias in aliases
                    if str(alias).upper().startswith(_CVE_PREFIX)
                ]
                if vuln_id.upper().startswith(_CVE_PREFIX):
                    cves.append(vuln_id.upper())
                refs = [
                    str(item.get("url"))
                    for item in vulnerability.get("references", [])
                    if isinstance(item, dict)
                    and isinstance(item.get("url"), str)
                    and item["url"].startswith(("http://", "https://"))
                ]
                details = vulnerability.get("database_specific") or {}
                findings.append(
                    Finding(
                        source="osv_scanner",
                        finding_id=vuln_id,
                        title=f"{vuln_id}: {name}",
                        description=str(vulnerability.get("summary") or "") or None,
                        severity=str(details.get("severity") or "unknown").lower(),
                        matched_at=f"{name}@{version}",
                        references=list(dict.fromkeys(refs)),
                        cve_ids=list(dict.fromkeys(cves)),
                        raw={
                            "package": name,
                            "version": version,
                            "ecosystem": package.get("ecosystem"),
                            "modified": vulnerability.get("modified"),
                            "published": vulnerability.get("published"),
                        },
                    )
                )
    warnings = [] if findings else ["OSV-Scanner report contains no vulnerability records."]
    return ParseResult(parser="osv_scanner_json", services=[], findings=findings, warnings=warnings)
