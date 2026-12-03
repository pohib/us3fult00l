"""Input format detection and parser dispatch."""

import json

from vre.core.exceptions import ScanParseError
from vre.core.models import ParseResult, ScanInput, ServiceFingerprint
from vre.input.nessus import parse_nessus_xml
from vre.input.nmap_grepable import parse_nmap_grepable
from vre.input.nmap_text import parse_nmap_text
from vre.input.nmap_xml import parse_nmap_xml
from vre.input.nuclei import parse_nuclei_json, parse_nuclei_text
from vre.input.sarif import parse_sarif
from vre.input.trivy import parse_trivy_json
from vre.input.zap import parse_zap_xml


def _detect_format(raw: str) -> str:
    stripped = raw.lstrip()
    if "<NessusClientData_v2" in stripped:
        return "nessus_xml"
    if "<OWASPZAPReport" in stripped:
        return "zap_xml"
    if stripped.startswith("<?xml") or stripped.startswith("<nmaprun"):
        return "nmap_xml"
    if any(
        line.startswith("Host:") and "Ports:" in line for line in raw.splitlines()
    ):
        return "nmap_grepable"
    first_line = next((line.strip() for line in raw.splitlines() if line.strip()), "")
    if any(
        line.strip().startswith("[")
        and "] [" in line
        and "http" in line.lower()
        for line in raw.splitlines()
    ):
        return "nuclei_text"
    if stripped.startswith(("{", "[")):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            try:
                payload = json.loads(first_line)
            except json.JSONDecodeError:
                payload = None
        first_item = payload[0] if isinstance(payload, list) and payload else payload
        if isinstance(first_item, dict) and isinstance(first_item.get("runs"), list):
            return "sarif"
        if isinstance(first_item, dict) and isinstance(first_item.get("Results"), list):
            return "trivy_json"
        if isinstance(first_item, dict) and (
            "template-id" in first_item or "templateID" in first_item
        ):
            if "\n" in raw and not raw.lstrip().startswith("["):
                return "nuclei_jsonl"
            return "nuclei_json"
        return "json"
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

    if input_format == "sarif":
        return parse_sarif(raw)
    if input_format == "trivy_json":
        return parse_trivy_json(raw)
    if input_format == "nessus_xml":
        return parse_nessus_xml(raw)
    if input_format == "zap_xml":
        return parse_zap_xml(raw)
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
