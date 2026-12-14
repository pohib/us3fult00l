"""Parser for Anchore Grype JSON vulnerability reports."""

import json
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult

_CVE_PREFIX = "CVE-"


def parse_grype_json(text: str) -> ParseResult:
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Grype JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("matches"), list):
        raise ScanParseError("Grype JSON must contain a 'matches' array")
    findings: list[Finding] = []
    for match in payload["matches"]:
        if not isinstance(match, dict):
            continue
        vulnerability = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        if not isinstance(vulnerability, dict) or not isinstance(artifact, dict):
            continue
        vuln_id = str(vulnerability.get("id") or "unknown")
        related = vulnerability.get("relatedVulnerabilities") or []
        cves = [vuln_id.upper()] if vuln_id.upper().startswith(_CVE_PREFIX) else []
        for item in related:
            if isinstance(item, dict):
                identifier = str(item.get("id") or "")
                if identifier.upper().startswith(_CVE_PREFIX):
                    cves.append(identifier.upper())
        cvss_rows = vulnerability.get("cvss") or []
        score = None
        if cvss_rows and isinstance(cvss_rows[0], dict):
            metrics = cvss_rows[0].get("metrics") or {}
            score = metrics.get("baseScore") if isinstance(metrics, dict) else None
        package = str(artifact.get("name") or "unknown package")
        version = str(artifact.get("version") or "")
        fix = vulnerability.get("fix") or {}
        fixed_versions = fix.get("versions", []) if isinstance(fix, dict) else []
        findings.append(
            Finding(
                source="grype",
                finding_id=vuln_id,
                title=f"{vuln_id}: {package}",
                description=str(vulnerability.get("description") or "") or None,
                severity=str(vulnerability.get("severity") or "unknown").lower(),
                cvss_score=float(score) if score is not None else None,
                matched_at=f"{package}@{version}",
                cve_ids=list(dict.fromkeys(cves)),
                references=[
                    str(item)
                    for item in vulnerability.get("urls", [])
                    if isinstance(item, str) and item.startswith(("http://", "https://"))
                ],
                raw={
                    "package": package,
                    "installed_version": version,
                    "fixed_versions": fixed_versions,
                    "ecosystem": artifact.get("type"),
                    "purl": artifact.get("purl"),
                },
            )
        )
    warnings = [] if findings else ["Grype report contains no vulnerability matches."]
    return ParseResult(parser="grype_json", services=[], findings=findings, warnings=warnings)
