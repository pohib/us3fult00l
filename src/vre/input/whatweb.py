"""Parser for WhatWeb JSON output (-a/--log-json)."""

import json
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult


def parse_whatweb_json(text: str) -> ParseResult:
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid WhatWeb JSON: {exc}") from exc
    records = payload if isinstance(payload, list) else [payload]
    findings: list[Finding] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        target = str(record.get("target") or record.get("url") or "unknown")
        plugins = record.get("plugins") or {}
        if isinstance(plugins, dict):
            for name, details in plugins.items():
                findings.append(
                    Finding(
                        source="whatweb",
                        finding_id=str(name),
                        title=f"Technology fingerprint: {name}",
                        description=str(details)[:4000],
                        host=target,
                        matched_at=target,
                        tags=["technology-detection"],
                        raw={"plugin": str(name), "details": details if isinstance(details, dict) else str(details)},
                    )
                )
    warnings = [] if findings else ["WhatWeb report contains no plugin fingerprints."]
    return ParseResult(parser="whatweb_json", services=[], findings=findings, warnings=warnings)
