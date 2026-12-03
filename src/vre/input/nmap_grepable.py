"""Parser for Nmap grepable (-oG) output."""

import re

from vre.core.models import ParseResult, ServiceFingerprint

_HOST = re.compile(r"^Host:\s+(?P<host>\S+)")
_PORTS = re.compile(r"\bPorts:\s+(?P<ports>.*?)(?:\s+Ignored State:|$)", re.IGNORECASE)


def parse_nmap_grepable(text: str) -> ParseResult:
    services: list[ServiceFingerprint] = []
    saw_nmap = False
    for line in text.splitlines():
        if not line.startswith("Host:"):
            continue
        saw_nmap = True
        host_match = _HOST.match(line)
        ports_match = _PORTS.search(line)
        if not host_match or not ports_match:
            continue
        host = host_match.group("host")
        for entry in ports_match.group("ports").split(","):
            fields = entry.strip().split("/", 7)
            if len(fields) < 7 or fields[1].lower() not in {"open", "open|filtered"}:
                continue
            port_text, state, protocol, _owner, service, _rpc, version = fields[:7]
            try:
                port = int(port_text)
            except ValueError:
                continue
            product = version.strip().rstrip("/") or None
            services.append(
                ServiceFingerprint(
                    host=host,
                    port=port,
                    protocol=protocol.lower() or "tcp",
                    service=service or None,
                    product=product,
                    source="nmap_grepable",
                )
            )
    warnings: list[str] = []
    if not saw_nmap:
        warnings.append("Input did not contain recognizable Nmap grepable output.")
    elif not services:
        warnings.append("Nmap grepable output contained no parsed open services.")
    return ParseResult(
        parser="nmap_grepable",
        services=services,
        warnings=warnings,
    )
