"""Parser for human-readable Nmap output, including NSE and service fingerprints."""

from __future__ import annotations

import re

from vre.core.models import Finding, HostFingerprint, ParseResult, ServiceFingerprint

_PORT_LINE = re.compile(
    r"^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+"
    r"(?P<state>[\w|]+)\s+"
    r"(?P<service>\S+)"
    r"(?:\s+(?P<details>.*))?$",
    re.IGNORECASE,
)
_HOST_LINE = re.compile(r"^Nmap scan report for\s+(?P<host>.+)$", re.IGNORECASE)
_PRODUCT_VERSION = re.compile(
    r"^(?P<product>.+?)\s+(?P<version>\d[\w.+:~\-]*)(?:\s+(?P<extra>.*))?$"
)
_SCRIPT_HEADER = re.compile(
    r"^\|(?:\s+(?P<script>[A-Za-z0-9_.-]+)|_(?P<final_script>[A-Za-z0-9_.-]+)):"
    r"\s*(?P<output>.*)$"
)
_FINGERPRINT_HEADER = re.compile(r"^SF-Port(?P<port>\d+)-(?P<protocol>TCP|UDP):", re.IGNORECASE)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_URL = re.compile(r"https?://\S+", re.IGNORECASE)
_LATENCY = re.compile(r"Host is up \((?P<latency>[0-9.]+)s latency\)")
_MAC = re.compile(
    r"^MAC Address:\s*(?P<mac>[0-9A-F:]{17})(?:\s*\((?P<vendor>.*)\))?$",
    re.IGNORECASE,
)


def _parse_tls_certificate_output(output: str) -> dict[str, str]:
    fields = {
        "subject",
        "issuer",
        "not valid before",
        "not valid after",
        "public key type",
        "public key bits",
        "signature algorithm",
        "md5",
        "sha-1",
        "sha-256",
    }
    certificate: dict[str, str] = {}
    for line in output.splitlines():
        key, separator, value = line.partition(":")
        normalized_key = key.strip().lower()
        if separator and normalized_key in fields:
            certificate[normalized_key.replace(" ", "_").replace("-", "_")] = value.strip()
    return certificate


def _port_from_location(location: str) -> int | None:
    match = re.search(r":(\d+)/(?:tcp|udp)$", location)
    return int(match.group(1)) if match else None


def parse_nmap_text(text: str) -> ParseResult:
    """Parse Nmap normal output (-oN) and retain host, port and probe evidence."""
    current_host = "unknown"
    services: list[ServiceFingerprint] = []
    hosts: dict[str, HostFingerprint] = {}
    findings: list[Finding] = []
    warnings: list[str] = []
    saw_nmap = False
    active_script: str | None = None
    script_lines: list[str] = []
    script_location = "unknown"
    fingerprint_port: int | None = None
    fingerprint_protocol = "tcp"
    fingerprint_lines: list[str] = []

    def host_record(address: str) -> HostFingerprint:
        if address not in hosts:
            hosts[address] = HostFingerprint(address=address)
        return hosts[address]

    def flush_script() -> None:
        nonlocal active_script, script_lines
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
                port=_port_from_location(script_location),
                cve_ids=list(dict.fromkeys(item.upper() for item in _CVE.findall(output))),
                cwe_ids=list(dict.fromkeys(item.upper() for item in _CWE.findall(output))),
                references=list(dict.fromkeys(_URL.findall(output))),
                raw={
                    "script_id": active_script,
                    "output": output,
                    **(
                        {"certificate": _parse_tls_certificate_output(output)}
                        if active_script == "ssl-cert"
                        else {}
                    ),
                },
            )
        )
        active_script = None
        script_lines = []

    def flush_fingerprint() -> None:
        nonlocal fingerprint_port, fingerprint_lines
        if fingerprint_port is None:
            return
        raw_fingerprint = "\n".join(fingerprint_lines).strip()
        findings.append(
            Finding(
                source="nmap_service_fingerprint",
                finding_id=f"{fingerprint_protocol}/{fingerprint_port}",
                title=(
                    "Unrecognized Nmap service fingerprint "
                    f"({fingerprint_protocol}/{fingerprint_port})"
                ),
                description=raw_fingerprint,
                host=current_host,
                port=fingerprint_port,
                matched_at=f"{current_host}:{fingerprint_port}/{fingerprint_protocol}",
                raw={
                    "port": fingerprint_port,
                    "protocol": fingerprint_protocol,
                    "fingerprint": raw_fingerprint,
                },
            )
        )
        fingerprint_port = None
        fingerprint_lines = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        fingerprint_match = _FINGERPRINT_HEADER.match(line)
        if fingerprint_match:
            flush_script()
            flush_fingerprint()
            fingerprint_port = int(fingerprint_match.group("port"))
            fingerprint_protocol = fingerprint_match.group("protocol").lower()
            fingerprint_lines = [line]
            saw_nmap = True
            continue
        if fingerprint_port is not None:
            if line.startswith(("MAC Address:", "Nmap done:", "Service detection performed")):
                flush_fingerprint()
            else:
                fingerprint_lines.append(line)
                continue

        script_match = _SCRIPT_HEADER.match(line)
        if script_match:
            flush_script()
            active_script = script_match.group("script") or script_match.group("final_script")
            script_lines = [script_match.group("output")]
            script_location = (
                f"{services[-1].host}:{services[-1].port}/{services[-1].protocol}"
                if services and services[-1].host == current_host
                else current_host
            )
            saw_nmap = True
            continue
        if active_script is not None and line.startswith("|"):
            script_lines.append(line.lstrip("|_ ").strip())
            continue
        if active_script is not None:
            flush_script()

        if line.startswith("Nmap scan report for "):
            saw_nmap = True
            match = _HOST_LINE.match(line)
            if match:
                host_value = match.group("host")
                ip_match = re.search(r"\(([^()]+)\)$", host_value)
                current_host = ip_match.group(1) if ip_match else host_value
                host = host_record(current_host)
                if ip_match:
                    host.hostname = host_value[:ip_match.start()].strip()
            continue

        if line.startswith(("Starting Nmap", "Nmap done:", "Service detection performed")):
            saw_nmap = True
            continue

        host = host_record(current_host)
        latency_match = _LATENCY.search(line)
        if latency_match:
            host.status = "up"
            host.latency_ms = float(latency_match.group("latency")) * 1000
            saw_nmap = True
            continue
        if line == "Host is up.":
            host.status = "up"
            saw_nmap = True
            continue
        mac_match = _MAC.match(line)
        if mac_match:
            host.mac_address = mac_match.group("mac").upper()
            host.mac_vendor = mac_match.group("vendor")
            saw_nmap = True
            continue
        if line.startswith(("OS details:", "Running:")):
            host.os_matches.append(line.split(":", 1)[1].strip())
            saw_nmap = True
            continue
        if line.startswith("Uptime:"):
            host.uptime = line.split(":", 1)[1].strip()
            saw_nmap = True
            continue
        if line.startswith("Network Distance:"):
            host.network_distance = line.split(":", 1)[1].strip()
            saw_nmap = True
            continue
        if line.startswith("Service Info:"):
            host.service_info = line.split(":", 1)[1].strip()
            saw_nmap = True
            continue
        if line.startswith(("PORT ", "SERVICE ", "VERSION ")):
            saw_nmap = True
            continue

        match = _PORT_LINE.match(line)
        if not match:
            if line.startswith(("Nmap done:", "Starting Nmap", "Service detection performed")):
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
                state=match.group("state").lower(),
                service=match.group("service"),
                product=product,
                version=version,
                extra_info=extra,
                source="nmap_text",
            )
        )

    flush_script()
    flush_fingerprint()

    for finding in findings:
        if finding.port is None:
            continue
        service = next(
            (
                item for item in services
                if item.host == finding.host and item.port == finding.port
            ),
            None,
        )
        if service is None:
            continue
        hints: list[str] = []
        certificate = finding.raw.get("certificate")
        if isinstance(certificate, dict):
            subject = certificate.get("subject")
            if isinstance(subject, str) and not service.product:
                common_name = re.search(r"commonName=([^/]+)", subject, re.IGNORECASE)
                if common_name:
                    hints.append(common_name.group(1).strip())
        evidence = (finding.description or "").lower()
        if "ollama is running" in evidence:
            hints.append("Ollama")
        service.identity_hints = list(dict.fromkeys([*service.identity_hints, *hints]))

    if not saw_nmap:
        warnings.append("Input did not contain recognizable Nmap output.")
    if saw_nmap and not services and not findings:
        warnings.append(
            "Nmap output was recognized, but no services or NSE/fingerprint evidence were parsed."
        )
    return ParseResult(
        parser="nmap_text",
        services=services,
        hosts=list(hosts.values()),
        findings=findings,
        warnings=warnings,
    )
