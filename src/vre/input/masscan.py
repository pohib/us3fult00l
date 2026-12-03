"""Parser for Masscan JSON (-oJ) output."""

import json
from typing import Any

from vre.core.exceptions import ScanParseError
from vre.core.models import ParseResult, ServiceFingerprint


def parse_masscan_json(text: str) -> ParseResult:
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScanParseError(f"Invalid Masscan JSON: {exc}") from exc
    if not isinstance(payload, list):
        raise ScanParseError("Masscan JSON must be an array of host records")
    services: list[ServiceFingerprint] = []
    for host_record in payload:
        if not isinstance(host_record, dict):
            continue
        host = str(host_record.get("ip") or host_record.get("host") or "unknown")
        for port_record in host_record.get("ports") or []:
            if not isinstance(port_record, dict) or port_record.get("status") != "open":
                continue
            try:
                port = int(port_record.get("port"))
            except (TypeError, ValueError):
                continue
            protocol = str(port_record.get("proto") or "tcp")
            service = port_record.get("service")
            if isinstance(service, dict):
                service = service.get("name")
            services.append(
                ServiceFingerprint(
                    host=host,
                    port=port,
                    protocol=protocol,
                    service=str(service) if service else None,
                    source="masscan",
                )
            )
    warnings = [] if services else ["Masscan report contains no open ports."]
    return ParseResult(parser="masscan_json", services=services, warnings=warnings)
