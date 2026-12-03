"""Parser for common human-readable Nmap output."""

import re

from vre.core.models import ParseResult, ServiceFingerprint

_PORT_LINE = re.compile(
    r"^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+"
    r"(?P<state>open|open\|filtered)\s+"
    r"(?P<service>\S+)"
    r"(?:\s+(?P<details>.*))?$",
    re.IGNORECASE,
)
_HOST_LINE = re.compile(r"^Nmap scan report for\s+(?P<host>.+)$", re.IGNORECASE)
_PRODUCT_VERSION = re.compile(
    r"^(?P<product>.+?)\s+(?P<version>\d[\w.+:~\-]*)"
    r"(?:\s+\((?P<extra>.*)\))?$"
)


def parse_nmap_text(text: str) -> ParseResult:
    """Parse common Nmap -oN output; unknown lines are ignored with warnings."""
    current_host = "unknown"
    services: list[ServiceFingerprint] = []
    warnings: list[str] = []
    saw_nmap = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("Nmap scan report for "):
            saw_nmap = True
            match = _HOST_LINE.match(line)
            if match:
                host_value = match.group("host")
                # Nmap may render: hostname (192.0.2.10)
                ip_match = re.search(r"\(([^()]+)\)$", host_value)
                current_host = ip_match.group(1) if ip_match else host_value
            continue
        if line.startswith("PORT ") or line.startswith("SERVICE ") or line.startswith("VERSION "):
            saw_nmap = True
            continue
        match = _PORT_LINE.match(line)
        if not match:
            if line.startswith("Nmap done:") or line.startswith("Starting Nmap"):
                saw_nmap = True
            continue

        saw_nmap = True
        details = (match.group("details") or "").strip()
        product = version = extra = None
        if details:
            product_match = _PRODUCT_VERSION.match(details)
            if product_match:
                product = product_match.group("product").strip()
                version = product_match.group("version").strip()
                extra = product_match.group("extra")
            else:
                product = details

        services.append(
            ServiceFingerprint(
                host=current_host,
                port=int(match.group("port")),
                protocol=match.group("proto").lower(),
                service=match.group("service"),
                product=product,
                version=version,
                extra_info=extra,
                source="nmap_text",
            )
        )

    if not saw_nmap:
        warnings.append("Input did not contain recognizable Nmap output.")
    if saw_nmap and not services:
        warnings.append("Nmap output was recognized, but no open service lines were parsed.")
    return ParseResult(parser="nmap_text", services=services, warnings=warnings)
