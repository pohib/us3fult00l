"""Input format detection and parser dispatch."""

import hashlib
import json
import re

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, HostFingerprint, ParseResult, ScanInput, ServiceFingerprint
from vre.input.burp import parse_burp_xml
from vre.input.grype import parse_grype_json
from vre.input.masscan import parse_masscan_json
from vre.input.nessus import parse_nessus_xml
from vre.input.nikto import parse_nikto_text
from vre.input.nmap_grepable import parse_nmap_grepable
from vre.input.nmap_text import parse_nmap_text
from vre.input.nmap_xml import parse_nmap_xml
from vre.input.nuclei import parse_nuclei_json, parse_nuclei_text
from vre.input.openvas import parse_openvas_xml
from vre.input.osv_scanner import parse_osv_scanner_json
from vre.input.sarif import parse_sarif
from vre.input.sbom import parse_cyclonedx_json, parse_spdx_json
from vre.input.source_analysis import parse_source_code
from vre.input.sqlmap import parse_sqlmap_text
from vre.input.trivy import parse_trivy_json
from vre.input.whatweb import parse_whatweb_json
from vre.input.zap import parse_zap_xml


def _detect_format(raw: str) -> str:
    stripped = raw.lstrip()
    if "<NessusClientData_v2" in raw:
        return "nessus_xml"
    if "<issues" in raw and "<issue>" in raw:
        return "burp_xml"
    lowered_xml = raw.lower()
    if "<report" in lowered_xml and ("<results>" in lowered_xml or "<result " in lowered_xml):
        return "openvas_xml"
    if "<OWASPZAPReport" in raw:
        return "zap_xml"
    if stripped.startswith("<?xml") or stripped.startswith("<nmaprun"):
        return "nmap_xml"
    if any(line.startswith("Host:") and "Ports:" in line for line in raw.splitlines()):
        return "nmap_grepable"
    first_line = next((line.strip() for line in raw.splitlines() if line.strip()), "")
    if any(
        line.strip().startswith("[") and "] [" in line and "http" in line.lower()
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
        if isinstance(first_item, dict) and first_item.get("bomFormat") == "CycloneDX":
            return "cyclonedx_json"
        if isinstance(first_item, dict) and isinstance(first_item.get("spdxVersion"), str):
            return "spdx_json"
        if isinstance(first_item, dict) and isinstance(first_item.get("matches"), list):
            return "grype_json"
        if isinstance(first_item, dict) and isinstance(first_item.get("results"), list):
            return "osv_scanner_json"
        if isinstance(first_item, dict) and isinstance(first_item.get("runs"), list):
            return "sarif"
        if isinstance(first_item, dict) and isinstance(first_item.get("Results"), list):
            return "trivy_json"
        if isinstance(first_item, dict) and (
            "template-id" in first_item or "templateID" in first_item
        ):
            return "nuclei_jsonl" if "\n" in raw and not stripped.startswith("[") else "nuclei_json"
        if isinstance(first_item, dict) and ("ip" in first_item and "ports" in first_item):
            return "masscan_json"
        if isinstance(first_item, dict) and (
            "plugins" in first_item or "http_status" in first_item
        ):
            return "whatweb_json"
        return "json"
    lowered = raw.lower()
    if ("sqlmap" in lowered or "back-end dbms:" in lowered) and any(
        marker in lowered for marker in ("parameter:", "back-end dbms:", "sql injection")
    ):
        return "sqlmap_text"
    if "nikto" in lowered and (
        "target ip:" in lowered
        or any(line.lstrip().startswith("+") for line in raw.splitlines())
    ):
        return "nikto_text"
    if "Nmap scan report for" in raw or "Starting Nmap" in raw:
        return "nmap"
    if any(re.match(r"^\d+/(tcp|udp)\s+open\b", line.strip()) for line in raw.splitlines()):
        return "nmap"
    return "unknown"


def parse_scan(scan: ScanInput) -> ParseResult:
    original_raw = scan.raw_text or ""
    source_sha256 = hashlib.sha256(original_raw.encode("utf-8")).hexdigest()
    raw = original_raw.lstrip("\ufeff")
    raw = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))", "", raw)
    if not raw.strip():
        raise ScanParseError("raw_text must not be empty")

    input_format = scan.format
    if input_format == "auto":
        input_format = _detect_format(raw)

    if input_format == "source_code":
        result = parse_source_code(raw, scan.source_name or "source.py")
        result.source_name = scan.source_name
        result.source_sha256 = source_sha256
        result.source_content = original_raw
        return result

    dispatch = {
        "sarif": parse_sarif,
        "cyclonedx_json": parse_cyclonedx_json,
        "spdx_json": parse_spdx_json,
        "trivy_json": parse_trivy_json,
        "nessus_xml": parse_nessus_xml,
        "zap_xml": parse_zap_xml,
        "nmap_xml": parse_nmap_xml,
        "nmap_grepable": parse_nmap_grepable,
        "nmap": parse_nmap_text,
        "nuclei_jsonl": parse_nuclei_json,
        "nuclei_json": parse_nuclei_json,
        "nuclei_text": parse_nuclei_text,
        "sqlmap_text": parse_sqlmap_text,
        "whatweb_json": parse_whatweb_json,
        "masscan_json": parse_masscan_json,
        "openvas_xml": parse_openvas_xml,
        "nikto_text": parse_nikto_text,
        "burp_xml": parse_burp_xml,
        "grype_json": parse_grype_json,
        "osv_scanner_json": parse_osv_scanner_json,
    }
    parser = dispatch.get(input_format)
    if parser is not None:
        result = parser(raw)
        result.source_name = scan.source_name
        result.source_sha256 = source_sha256
        result.source_content = original_raw
        return result
    if input_format == "json":
        try:
            payload = json.loads(raw)
            if isinstance(payload, list):
                rows = payload
                host_rows: list[dict[str, object]] = []
                finding_rows: list[dict[str, object]] = []
            elif isinstance(payload, dict):
                rows = payload.get("services", [])
                host_rows = payload.get("hosts", [])
                finding_rows = payload.get("findings", [])
            else:
                raise TypeError("JSON root must be an object or array")

            if not isinstance(rows, list):
                raise TypeError("JSON services must be an array")
            if not isinstance(host_rows, list) or not isinstance(finding_rows, list):
                raise TypeError("JSON hosts and findings must be arrays")
            if rows and isinstance(rows[0], dict) and "fingerprint" in rows[0]:
                rows = [item["fingerprint"] for item in rows]
            services = [ServiceFingerprint.model_validate(row) for row in rows]
            hosts = [HostFingerprint.model_validate(row) for row in host_rows]
            findings = [Finding.model_validate(row) for row in finding_rows]
            warnings = []
            if not services and not findings:
                warnings.append("JSON was valid, but no services or findings were recognized.")
            return ParseResult(
                parser="json",
                source_content=original_raw,
                source_name=scan.source_name,
                source_sha256=source_sha256,
                services=services,
                hosts=hosts,
                findings=findings,
                warnings=warnings,
            )
        except (ValueError, TypeError, AttributeError) as exc:
            raise ScanParseError(f"Invalid APTT JSON input: {exc}") from exc
    raise ScanParseError(f"Unsupported input format: {input_format}")
