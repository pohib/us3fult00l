"""Input format detection and parser dispatch."""

import json

from vre.core.exceptions import ScanParseError
from vre.core.models import ParseResult, ScanInput, ServiceFingerprint
from vre.input.nmap_text import parse_nmap_text
from vre.input.nmap_xml import parse_nmap_xml


def parse_scan(scan: ScanInput) -> ParseResult:
    raw = scan.raw_text or ""
    if not raw.strip():
        raise ScanParseError("raw_text must not be empty")

    input_format = scan.format
    if input_format == "auto":
        stripped = raw.lstrip()
        if stripped.startswith("<?xml") or stripped.startswith("<nmaprun"):
            input_format = "nmap_xml"
        elif stripped.startswith("{") or stripped.startswith("["):
            input_format = "json"
        else:
            input_format = "nmap"

    if input_format == "nmap_xml":
        return parse_nmap_xml(raw)
    if input_format == "nmap":
        return parse_nmap_text(raw)
    if input_format == "json":
        try:
            payload = json.loads(raw)
            rows = payload if isinstance(payload, list) else payload.get("services", [])
            services = [ServiceFingerprint.model_validate(row) for row in rows]
            return ParseResult(parser="json", services=services)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ScanParseError(f"Invalid VRE JSON input: {exc}") from exc
    raise ScanParseError(f"Unsupported input format: {input_format}")
