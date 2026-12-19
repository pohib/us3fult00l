"""ProjectDiscovery httpx adapter for low-impact HTTP service discovery."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from vre.application.tool_profiles import ToolOptionProfileStore, validate_tool_additional_args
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
    host_ip: str | None = None


class HttpxAdapter:
    """Build bounded HTTPX commands and pin DNS targets to authorized IPs."""

    def __init__(
        self, binary_name: str = "pd-httpx", *,
        profile_store: ToolOptionProfileStore | None = None,
    ) -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("httpx")
        if capability is None:
            raise RuntimeError("HTTPX capability is missing from the built-in registry.")
        self._capability = capability
        self._profile_store = profile_store or ToolOptionProfileStore()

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
        try:
            parsed = urlsplit(raw)
        except ValueError as exc:
            raise ValueError("HTTPX target must be one absolute HTTP(S) URL.") from exc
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
        hostname = parsed.hostname
        try:
            address = ipaddress.ip_address(hostname)
            normalized_host = (
                f"[{address.compressed}]" if address.version == 6 else address.compressed
            )
        except ValueError:
            if "%" in hostname or ":" in hostname:
                raise ValueError("HTTPX target hostname is invalid.") from None
            try:
                ascii_hostname = hostname.rstrip(".").encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ValueError("HTTPX target hostname is invalid.") from exc
            labels = ascii_hostname.split(".")
            if (
                not ascii_hostname
                or len(ascii_hostname) > 253
                or any(
                    not label or len(label) > 63
                    or not label[0].isalnum() or not label[-1].isalnum()
                    or any(not (char.isalnum() or char == "-") for char in label)
                    for label in labels
                )
            ):
                raise ValueError("HTTPX target hostname is invalid.") from None
            normalized_host = ascii_hostname
        try:
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        except ValueError as exc:
            raise ValueError("HTTPX target has an invalid port.") from exc
        if not 1 <= port <= 65535:
            raise ValueError("HTTPX target port must be between 1 and 65535.")
        scheme = parsed.scheme.lower()
        default_port = 443 if scheme == "https" else 80
        netloc = normalized_host if port == default_port else f"{normalized_host}:{port}"
        return urlunsplit((scheme, netloc, "/", "", "")), port, scheme

    def build_command(
        self,
        *,
        target: str,
        options: dict[str, object] | None = None,
        executable_path: str | None = None,
        resolved_targets: tuple[str, ...] | None = None,
    ) -> ToolCommand:
        resolved = self._profile_store.resolve_options(self._capability, options or {})
        normalized, _, _ = self.normalize_target(target)
        parsed = urlsplit(normalized)
        try:
            ipaddress.ip_address(parsed.hostname or "")
            is_ip_literal = True
        except ValueError:
            is_ip_literal = False

        stdin_data: bytes | None = None
        if is_ip_literal:
            if resolved_targets:
                raise ValueError("Pinned DNS addresses are only valid for hostname targets.")
            input_args = ("-u", normalized, "-no-stdin")
        else:
            if not resolved_targets:
                raise ValueError("HTTPX hostname execution requires pinned resolved IP addresses.")
            if len(resolved_targets) > 256:
                raise ValueError("HTTPX hostname resolution returned more than 256 addresses.")
            addresses: list[str] = []
            for item in resolved_targets:
                try:
                    addresses.append(str(ipaddress.ip_address(item)))
                except ValueError as exc:
                    raise ValueError(
                        "HTTPX pinned targets must contain only IP addresses."
                    ) from exc
            if len(set(addresses)) != len(addresses):
                raise ValueError("HTTPX pinned target addresses must be unique.")
            stdin_data = b"".join(
                (
                    json.dumps(
                        {"target": normalized, "ip": address},
                        separators=(",", ":"),
                    ) + "\n"
                ).encode("utf-8")
                for address in addresses
            )
            if len(stdin_data) > 65536:
                raise ValueError("HTTPX pinned target input exceeds 64 KiB.")
            # JSONL stdin preserves Host and TLS SNI while pinning the dialed IP.
            input_args = ()

        args = [
            *input_args, "-json", "-silent", "-no-color", "-no-fallback-scheme",
        ]
        method = str(resolved.get("method", "GET"))
        args.extend(("-x", method))
        args.append("-sc")
        for key, flag in (
            ("title", "-title"), ("webserver", "-server"),
            ("content_type", "-ct"), ("technologies", "-td"), ("host_ip", "-ip"),
        ):
            if resolved.get(key, True):
                args.append(flag)
        args.extend((
            "-timeout", str(resolved.get("timeout", 10)),
            "-threads", str(resolved.get("threads", 1)),
            "-rstr", "1048576", "-rsts", "1048576",
            "-retries", str(resolved.get("retries", 0)),
            "-rate-limit", str(resolved.get("rate_limit", 5)),
        ))
        additional = validate_tool_additional_args(
            "httpx",
            str(resolved.get("additional_args", "[]")),
        )
        args.extend(additional)
        return ToolCommand(
            executable=executable_path or self.binary_name,
            args=tuple(args),
            target=normalized,
            environment={
                "HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "",
                "http_proxy": "", "https_proxy": "", "all_proxy": "",
                "NO_PROXY": "*", "no_proxy": "*",
            },
            stdin_data=stdin_data,
        )

    def parse_output(
        self,
        process: ProcessResult,
        *,
        target: str,
        resolved_targets: tuple[str, ...] = (),
    ) -> tuple[HttpxObservation, ...]:
        normalized, _, _ = self.normalize_target(target)
        expected = urlsplit(normalized)
        try:
            expected_ip = ipaddress.ip_address(expected.hostname or "")
        except ValueError:
            expected_ip = None
        allowed_addresses = {str(ipaddress.ip_address(item)) for item in resolved_targets}
        observations: dict[tuple[str, str], HttpxObservation] = {}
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
                raise ValueError(f"Invalid HTTPX JSONL at line {line_number}: {exc.msg}") from exc
            if not isinstance(item, dict):
                raise ValueError(f"HTTPX JSONL line {line_number} is not an object.")
            observed_url = item.get("url") or item.get("input")
            status = item.get("status_code")
            if (
                not isinstance(observed_url, str)
                or not isinstance(status, int)
                or isinstance(status, bool)
            ):
                raise ValueError(
                    f"HTTPX JSONL line {line_number} is missing URL or status_code."
                )
            try:
                parsed = urlsplit(observed_url)
                observed_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            except ValueError:
                continue
            if (
                parsed.scheme.lower() != expected.scheme
                or (parsed.hostname or "").lower() != (expected.hostname or "").lower()
                or observed_port != (expected.port or (443 if expected.scheme == "https" else 80))
            ):
                continue
            raw_host_ip = item.get("host_ip")
            observed_ip = None
            if raw_host_ip is not None:
                try:
                    observed_ip = ipaddress.ip_address(raw_host_ip)
                except ValueError:
                    continue
            if expected_ip is None:
                if observed_ip is None or str(observed_ip) not in allowed_addresses:
                    continue
            elif observed_ip is not None and observed_ip != expected_ip:
                continue
            if not 100 <= status <= 599:
                raise ValueError(f"HTTPX JSONL line {line_number} has an invalid HTTP status.")
            title = item.get("title")
            webserver = item.get("webserver")
            content_type = item.get("content_type")
            technologies = item.get("tech") or []
            endpoint_ip = str(observed_ip or expected_ip or "")
            observations[(normalized, endpoint_ip)] = HttpxObservation(
                url=normalized,
                status_code=status,
                title=title[:512] if isinstance(title, str) else None,
                webserver=webserver[:256] if isinstance(webserver, str) else None,
                content_type=content_type[:256] if isinstance(content_type, str) else None,
                technologies=tuple(
                    sorted({value[:128] for value in technologies if isinstance(value, str)})
                ) if isinstance(technologies, list) else (),
                host_ip=str(observed_ip) if observed_ip is not None else (
                    str(expected_ip) if expected_ip is not None else None
                ),
            )
        return tuple(observations[key] for key in sorted(observations))
