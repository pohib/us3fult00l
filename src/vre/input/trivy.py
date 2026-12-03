"""Parser for Trivy native JSON vulnerability reports."""

import json
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE_PREFIXES = ("CVE-", "GHSA-")


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def parse_trivy_json(text: str) -> ParseResult:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Trivy JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
        raise ScanParseError("Trivy JSON must contain a 'Results' array")

    findings: list[Finding] = []
    for result in payload["Results"]:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "unknown")
        artifact_class = str(result.get("Class") or "")
        artifact_type = str(result.get("Type") or "")
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            vulnerability_id = str(vulnerability.get("VulnerabilityID") or "unknown")
            references = _strings(vulnerability.get("References"))
            title = str(
                vulnerability.get("Title")
                or vulnerability.get("PkgName")
                or vulnerability_id
            )
            description = vulnerability.get("Description")
            cve_ids = [
                vulnerability_id.upper()
            ] if vulnerability_id.upper().startswith(_CVE_PREFIXES) else []
            findings.append(
                Finding(
                    source="trivy",
                    finding_id=vulnerability_id,
                    title=title,
                    description=description if isinstance(description, str) else None,
                    severity=str(vulnerability.get("Severity") or "unknown").lower(),
                    host=target,
                    matched_at=target,
                    references=references,
                    cve_ids=cve_ids,
                    raw={
                        "package": str(vulnerability.get("PkgName") or ""),
                        "installed_version": str(vulnerability.get("InstalledVersion") or ""),
                        "fixed_version": str(vulnerability.get("FixedVersion") or ""),
                        "artifact_class": artifact_class,
                        "artifact_type": artifact_type,
                        "primary_url": str(vulnerability.get("PrimaryURL") or ""),
                    },
                )
            )
    warnings = [] if findings else ["Trivy report contains no vulnerability results."]
    return ParseResult(parser="trivy_json", services=[], findings=findings, warnings=warnings)
