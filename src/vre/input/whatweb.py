"""Parser for WhatWeb JSON output (-a/--log-json)."""

import json
from typing import Any
from urllib.parse import urlsplit

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult, ServiceFingerprint


def _version_from(details: Any) -> str | None:
    if not isinstance(details, dict):
        return None
    value = details.get("version")
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def parse_whatweb_json(text: str) -> ParseResult:
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid WhatWeb JSON: {exc}") from exc
    records = payload if isinstance(payload, list) else [payload]
    findings: list[Finding] = []
    services: list[ServiceFingerprint] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        target = str(record.get("target") or record.get("url") or "unknown")
        parsed_url = urlsplit(target if "://" in target else f"http://{target}")
        host = parsed_url.hostname or target
        port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)
        plugins = record.get("plugins") or {}
        if isinstance(plugins, dict):
            for name, details in plugins.items():
                version = _version_from(details)
                findings.append(
                    Finding(
                        source="whatweb",
                        finding_id=str(name),
                        title=f"Technology fingerprint: {name}",
                        description=str(details)[:4000],
                        host=host,
                        port=port,
                        matched_at=target,
                        tags=["technology-detection"],
                        raw={
                            "plugin": str(name),
                            "details": details if isinstance(details, dict) else str(details),
                        },
                    )
                )
                if version:
                    services.append(
                        ServiceFingerprint(
                            host=host,
                            port=port,
                            protocol=parsed_url.scheme or "http",
                            service=str(name).lower(),
                            product=str(name),
                            version=version,
                            source="whatweb",
                        )
                    )
    warnings = [] if findings else ["WhatWeb report contains no plugin fingerprints."]
    return ParseResult(
        parser="whatweb_json",
        services=services,
        findings=findings,
        warnings=warnings,
    )
