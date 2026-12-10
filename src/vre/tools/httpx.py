"""ProjectDiscovery httpx adapter for low-impact HTTP service discovery."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from vre.tools.adapter import (
    ProcessResult,
    ToolAvailability,
    ToolCommand,
    probe_tool_version,
)
from vre.tools.registry import ToolCapability, create_default_tool_registry


@dataclass(frozen=True)
class HttpxObservation:
    url: str
    status_code: int
    title: str | None
    webserver: str | None
    content_type: str | None
    technologies: tuple[str, ...]


class HttpxAdapter:
    """Build bounded, non-redirecting HTTPX commands and parse JSONL output.

    Targets must contain an IP literal. This deliberately avoids a DNS
    rebinding window between Scope authorization and the scanner connection.
    """

    def __init__(self, binary_name: str = "pd-httpx") -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("httpx")
        if capability is None:
            raise RuntimeError("HTTPX capability is missing from the built-in registry.")
        self._capability = capability

    @property
    def capability(self) -> ToolCapability:
        return self._capability

    async def detect(self) -> ToolAvailability:
        return await probe_tool_version(
            self.binary_name,
            tool_id=self.capability.tool_id,
            version_args=("-version",),
            version_pattern=r"(?i)httpx\s+v?([0-9]+(?:\.[0-9]+){1,2})",
            minimum_version=(1, 6, 0),
        )

    @staticmethod
    def normalize_target(target: str) -> tuple[str, int, str]:
        raw = target.strip()
        if not raw or any(char in raw for char in "\r\n\x00"):
            raise ValueError("HTTPX target must be one absolute HTTP(S) URL.")
        parsed = urlsplit(raw)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError(
                "HTTPX accepts only an origin URL without credentials, query, or fragment."
            )
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError as exc:
            raise ValueError(
                "HTTPX execution currently requires an IP-literal target; "
                "hostname probing is disabled to prevent DNS rebinding."
            ) from exc
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError as exc:
            raise ValueError("HTTPX target has an invalid port.") from exc
        if not 1 <= port <= 65535:
            raise ValueError("HTTPX target port must be between 1 and 65535.")
        scheme = parsed.scheme.lower()
        host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        default_port = 443 if scheme == "https" else 80
        netloc = host if port == default_port else f"{host}:{port}"
        return urlunsplit((scheme, netloc, "/", "", "")), port, scheme

    def build_command(
        self, *, target: str, executable_path: str | None = None
    ) -> ToolCommand:
        normalized, _, _ = self.normalize_target(target)
        return ToolCommand(
            executable=executable_path or self.binary_name,
            args=(
                "-u", normalized,
                "-json",
                "-silent",
                "-no-color",
                "-no-fallback-scheme",
                "-no-stdin",
                "-x", "GET",
                "-sc",
                "-title",
                "-server",
                "-ct",
                "-td",
                "-timeout", "10",
                "-threads", "1",
                "-rstr", "1048576",
                "-rsts", "1048576",
                "-retries", "0",
            ),
            target=normalized,
            environment={
                "HTTP_PROXY": "",
                "HTTPS_PROXY": "",
                "ALL_PROXY": "",
                "http_proxy": "",
                "https_proxy": "",
                "all_proxy": "",
                "NO_PROXY": "*",
                "no_proxy": "*",
            },
        )

    def parse_output(
        self, process: ProcessResult, *, target: str
    ) -> tuple[HttpxObservation, ...]:
        normalized, _, _ = self.normalize_target(target)
        expected = urlsplit(normalized)
        observations: dict[str, HttpxObservation] = {}
        try:
            output = process.stdout.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("HTTPX output is not valid UTF-8.") from exc
        for line_number, line in enumerate(output.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid HTTPX JSONL at line {line_number}: {exc.msg}"
                ) from exc
            if not isinstance(item, dict):
                raise ValueError(f"HTTPX JSONL line {line_number} is not an object.")
            observed_url = item.get("url") or item.get("input")
            status = item.get("status_code")
            if not isinstance(observed_url, str) or not isinstance(status, int):
                raise ValueError(
                    f"HTTPX JSONL line {line_number} is missing URL or status_code."
                )
            parsed = urlsplit(observed_url)
            try:
                observed_ip = ipaddress.ip_address(parsed.hostname or "")
                observed_port = parsed.port or (
                    443 if parsed.scheme.lower() == "https" else 80
                )
            except ValueError:
                continue
            if (
                observed_ip != ipaddress.ip_address(expected.hostname or "")
                or parsed.scheme.lower() != expected.scheme
                or observed_port != (expected.port or (443 if expected.scheme == "https" else 80))
            ):
                continue
            if not 100 <= status <= 599:
                raise ValueError(
                    f"HTTPX JSONL line {line_number} has an invalid HTTP status."
                )
            title = item.get("title")
            webserver = item.get("webserver")
            content_type = item.get("content_type")
            technologies = item.get("tech") or []
            observations[normalized] = HttpxObservation(
                url=normalized,
                status_code=status,
                title=title[:512] if isinstance(title, str) else None,
                webserver=webserver[:256] if isinstance(webserver, str) else None,
                content_type=content_type[:256] if isinstance(content_type, str) else None,
                technologies=tuple(
                    sorted({value[:128] for value in technologies if isinstance(value, str)})
                ) if isinstance(technologies, list) else (),
            )
        return tuple(observations[key] for key in sorted(observations))
