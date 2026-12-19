"""Bounded ProjectDiscovery Nuclei adapter."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from vre.application.tool_profiles import ToolOptionProfileStore, validate_tool_additional_args
from vre.tools.adapter import ToolAvailability, ToolCommand, probe_tool_version
from vre.tools.registry import ToolCapability, create_default_tool_registry


class NucleiAdapter:
    """Build conservative JSONL Nuclei invocations for one scoped target."""

    def __init__(
        self, binary_name: str = "nuclei", *,
        profile_store: ToolOptionProfileStore | None = None,
    ) -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("nuclei")
        if capability is None:
            raise RuntimeError("Nuclei capability is missing from the built-in registry.")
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
            version_pattern=(
                r"(?i)(?:current version:\s*v?|nuclei[^\n]*?version:\s*v?)"
                r"([0-9]+(?:\.[0-9]+){1,2})"
            ),
            minimum_version=(3, 0, 0),
        )

    @staticmethod
    def normalize_target(target: str) -> str:
        raw = target.strip()
        if not raw or len(raw) > 2048 or any(c in raw for c in "\r\n\x00"):
            raise ValueError("Nuclei target must be one hostname, IP address, or HTTP(S) URL.")
        candidate = raw if "://" in raw else "https://" + raw
        try:
            parsed = urlsplit(candidate)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Nuclei target URL is invalid.") from exc
        if (
            parsed.scheme.lower() not in {"http", "https"} or not hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment
        ):
            raise ValueError(
                "Nuclei accepts one HTTP(S) target without credentials, query, or fragment."
            )
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Nuclei target port is invalid.")
        # Preserve a supplied path while canonicalizing the origin.
        try:
            address = ipaddress.ip_address(hostname)
            host = address.compressed
        except ValueError:
            try:
                host = hostname.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError:
                raise ValueError("Nuclei target hostname is invalid.") from None
            labels = host.split(".")
            if (
                not host or len(host) > 253
                or any(not label or len(label) > 63 for label in labels)
                or any(
                    not label[0].isalnum() or not label[-1].isalnum()
                    or any(not (char.isalnum() or char == "-") for char in label)
                    for label in labels
                )
            ):
                raise ValueError("Nuclei target hostname is invalid.") from None
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc += f":{port}"
        path = parsed.path or "/"
        return f"{parsed.scheme.lower()}://{netloc}{path}"

    def build_command(
        self, *, target: str, options: dict[str, object] | None = None,
        executable_path: str | None = None
    ) -> ToolCommand:
        normalized = self.normalize_target(target)
        resolved = self._profile_store.resolve_options(self._capability, options or {})
        args = [
            "-u", normalized, "-jsonl", "-silent", "-no-color",
            "-disable-redirects",
            "-rate-limit", str(resolved.get("rate_limit", 10)),
            "-bulk-size", str(resolved.get("bulk_size", 1)),
            "-concurrency", str(resolved.get("concurrency", 1)),
            "-retries", str(resolved.get("retries", 0)),
            "-timeout", str(resolved.get("timeout", 5)),
            "-severity", str(resolved.get("severity", "info,low,medium,high,critical")),
        ]
        for key, flag in (("tags", "-tags"), ("exclude_tags", "-etags"),
                          ("templates", "-t")):
            value = resolved.get(key)
            if value:
                args.extend((flag, str(value)))
        additional = validate_tool_additional_args(
            "nuclei",
            str(resolved.get("additional_args", "[]")),
        )
        args.extend(additional)
        return ToolCommand(
            executable=executable_path or self.binary_name,
            args=tuple(args),
            target=normalized,
        )
