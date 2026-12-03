"""Safe parser for Nmap XML output, including NSE script results."""

import re

from defusedxml import ElementTree

from vre.core.exceptions import ScanParseError
from vre.core.models import Finding, ParseResult, ServiceFingerprint

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def parse_nmap_xml(text: str) -> ParseResult:
    try:
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise ScanParseError(f"Invalid Nmap XML: {exc}") from exc

    services: list[ServiceFingerprint] = []
    findings: list[Finding] = []
    warnings: list[str] = []
    for host_node in root.findall("host"):
        addresses = host_node.findall("address")
        host = next(
            (
                node.attrib.get("addr", "unknown")
                for node in addresses
                if node.attrib.get("addrtype") in {"ipv4", "ipv6"}
            ),
            "unknown",
        )
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            if state_node is None or state_node.attrib.get("state") != "open":
                continue
            service_node = port_node.find("service")
            cpes = (
                [node.text for node in service_node.findall("cpe") if node.text]
                if service_node is not None
                else []
            )
            attrs = service_node.attrib if service_node is not None else {}
            port = int(port_node.attrib["portid"])
            protocol = port_node.attrib.get("protocol", "tcp")
            services.append(
                ServiceFingerprint(
                    host=host,
                    port=port,
                    protocol=protocol,
                    state=state_node.attrib.get("state", "unknown"),
                    service=attrs.get("name"),
                    product=attrs.get("product"),
                    version=attrs.get("version"),
                    extra_info=attrs.get("extrainfo"),
                    cpe=cpes,
                    source="nmap_xml",
                )
            )
            for script_node in port_node.findall("script"):
                findings.append(
                    _script_finding(
                        script_node.attrib.get("id", "nse-script"),
                        script_node.attrib.get("output", ""),
                        host,
                        f"{host}:{port}/{protocol}",
                    )
                )
        for script_node in host_node.findall("./hostscript/script"):
            findings.append(
                _script_finding(
                    script_node.attrib.get("id", "nse-script"),
                    script_node.attrib.get("output", ""),
                    host,
                    host,
                )
            )
    if not services and not findings:
        warnings.append("No open services or NSE script findings were found in Nmap XML.")
    return ParseResult(
        parser="nmap_xml",
        services=services,
        findings=findings,
        warnings=warnings,
    )


def _script_finding(script_id: str, output: str, host: str, location: str) -> Finding:
    return Finding(
        source="nmap_nse",
        finding_id=script_id,
        title=f"Nmap NSE: {script_id}",
        description=output or None,
        host=host,
        matched_at=location,
        cve_ids=list(dict.fromkeys(item.upper() for item in _CVE.findall(output))),
        cwe_ids=list(dict.fromkeys(item.upper() for item in _CWE.findall(output))),
        references=list(dict.fromkeys(_URL.findall(output))),
        raw={"script_id": script_id},
    )
