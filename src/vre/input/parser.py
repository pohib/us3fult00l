"""Input format detection and parser dispatch."""

import json

from vre.core.exceptions import ScanParseError
from vre.core.models import ParseResult, ScanInput, ServiceFingerprint
from vre.input.nmap_grepable import parse_nmap_grepable
from vre.input.nmap_text import parse_nmap_text
from vre.input.nmap_xml import parse_nmap_xml
from vre.input.nuclei import parse_nuclei_json, parse_nuclei_text


def _detect_format(raw: str) -> str:
    stripped = raw.lstrip()
    if stripped.startswith("<?xml") or stripped.startswith("<nmaprun"):
        return "nmap_xml"
    if stripped.startswith("Host:") and "Ports:" in stripped:
        return "nmap_grepable"
    if stripped.startswith(("{", "[")):
        try:
            first_payload = json.loads(stripped.splitlines()[0])
        except json.JSONDecodeError:
            first_payload = None
        if isinstance(first_payload, dict) and (
            "template-id" in first_payload or "templateID" in first_payload
        ):
            return "nuclei_jsonl"
        return "json"
    first_line = next((line.strip() for line in raw.splitlines() if line.strip()), "")
    if first_line.startswith("[") and "] [" in first_line and "http" in first_line.lower():
        return "nuclei_text"
    if "Nmap scan report for" in raw or "Starting Nmap" in raw:
        return "nmap"
    return "nmap"


def parse_scan(scan: ScanInput) -> ParseResult:
    raw = scan.raw_text or ""
    if not raw.strip():
        raise ScanParseError("raw_text must not be empty")

    input_format = scan.format
    if input_format == "auto":
        input_format = _detect_format(raw)

    if input_format == "nmap_xml":
        return parse_nmap_xml(raw)
    if input_format == "nmap_grepable":
        return parse_nmap_grepable(raw)
    if input_format == "nmap":
        return parse_nmap_text(raw)
    if input_format in {"nuclei_jsonl", "nuclei_json"}:
        return parse_nuclei_json(raw)
    if input_format == "nuclei_text":
        return parse_nuclei_text(raw)
    if input_format == "json":
        try:
            payload = json.loads(raw)
            rows = payload if isinstance(payload, list) else payload.get("services", [])
            services = [ServiceFingerprint.model_validate(row) for row in rows]
            return ParseResult(parser="json", services=services)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ScanParseError(f"Invalid VRE JSON input: {exc}") from exc
    raise ScanParseError(f"Unsupported input format: {input_format}")
