"""Safe parser for Nmap XML output."""

from defusedxml import ElementTree

from vre.core.models import ParseResult, ServiceFingerprint
from vre.core.exceptions import ScanParseError


def parse_nmap_xml(text: str) -> ParseResult:
    try:
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise ScanParseError(f"Invalid Nmap XML: {exc}") from exc

    services: list[ServiceFingerprint] = []
    warnings: list[str] = []
    for host_node in root.findall("host"):
        addresses = host_node.findall("address")
        host = next(
            (node.attrib.get("addr", "unknown") for node in addresses
             if node.attrib.get("addrtype") in {"ipv4", "ipv6"}),
            "unknown",
        )
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            if state_node is None or state_node.attrib.get("state") != "open":
                continue
            service_node = port_node.find("service")
            cpes = (
                [node.text for node in service_node.findall("cpe") if node.text]
                if service_node is not None else []
            )
            attrs = service_node.attrib if service_node is not None else {}
            services.append(
                ServiceFingerprint(
                    host=host,
                    port=int(port_node.attrib["portid"]),
                    protocol=port_node.attrib.get("protocol", "tcp"),
                    service=attrs.get("name"),
                    product=attrs.get("product"),
                    version=attrs.get("version"),
                    extra_info=attrs.get("extrainfo"),
                    cpe=cpes,
                    source="nmap_xml",
                )
            )
    if not services:
        warnings.append("No open services were found in the Nmap XML input.")
    return ParseResult(parser="nmap_xml", services=services, warnings=warnings)
