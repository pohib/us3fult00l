"""Parser for human-readable Nmap output, including NSE script sections."""

import re

from vre.core.models import Finding, ParseResult, ServiceFingerprint

_PORT_LINE = re.compile(
    r"^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+"
    r"(?P<state>open|open\|filtered)\s+"
    r"(?P<service>\S+)"
    r"(?:\s+(?P<details>.*))?$",
    re.IGNORECASE,
)
_HOST_LINE = re.compile(r"^Nmap scan report for\s+(?P<host>.+)$", re.IGNORECASE)
_PRODUCT_VERSION = re.compile(
    r"^(?P<product>.+?)\s+(?P<version>\d[\w.+:~\-]*)(?:\s+(?P<extra>.*))?$"
)
_SCRIPT_HEADER = re.compile(r"^\|_?\s*(?P<script>[A-Za-z0-9_.-]+):\s*(?P<output>.*)$")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


def parse_nmap_text(text: str) -> ParseResult:
    """Parse Nmap normal output (-oN) and preserve service/script evidence."""
    current_host = "unknown"
    services: list[ServiceFingerprint] = []
    findings: list[Finding] = []
    warnings: list[str] = []
    saw_nmap = False
    active_script: str | None = None
    script_lines: list[str] = []
    script_location = "unknown"

    def flush_script() -> None:
        if active_script is None:
            return
        output = "\n".join(script_lines).strip()
        findings.append(
            Finding(
                source="nmap_nse",
                finding_id=active_script,
                title=f"Nmap NSE: {active_script}",
                description=output or None,
                host=current_host,
                matched_at=script_location,
                cve_ids=list(dict.fromkeys(item.upper() for item in _CVE.findall(output))),
                cwe_ids=list(dict.fromkeys(item.upper() for item in _CWE.findall(output))),
                raw={"script_id": active_script},
            )
        )

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        script_match = _SCRIPT_HEADER.match(line)
        if script_match:
            flush_script()
            active_script = script_match.group("script")
            script_lines = [script_match.group("output")]
            script_location = (
                f"{services[-1].host}:{services[-1].port}/{services[-1].protocol}"
                if services
                else current_host
            )
            saw_nmap = True
            continue
        if active_script is not None and line.startswith("|"):
            script_lines.append(line.lstrip("|_ ").strip())
            continue
        if active_script is not None:
            flush_script()
            active_script = None
            script_lines = []

        if line.startswith("Nmap scan report for "):
            saw_nmap = True
            match = _HOST_LINE.match(line)
            if match:
                host_value = match.group("host")
                ip_match = re.search(r"\(([^()]+)\)$", host_value)
                current_host = ip_match.group(1) if ip_match else host_value
            continue
        if line.startswith(("PORT ", "SERVICE ", "VERSION ")):
            saw_nmap = True
            continue

        match = _PORT_LINE.match(line)
        if not match:
            if line.startswith(("Nmap done:", "Starting Nmap")):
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

    flush_script()
    if not saw_nmap:
        warnings.append("Input did not contain recognizable Nmap output.")
    if saw_nmap and not services and not findings:
        warnings.append(
            "Nmap output was recognized, but no open services or NSE findings were parsed."
        )
    return ParseResult(
        parser="nmap_text",
        services=services,
        findings=findings,
        warnings=warnings,
    )
