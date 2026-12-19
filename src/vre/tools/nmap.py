"""Nmap adapter: local detection and validated command construction only."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

from vre.application.tool_profiles import ToolOptionProfileStore
from vre.core.exceptions import ScanParseError
from vre.core.models import ParseResult
from vre.input.nmap_xml import parse_nmap_xml
from vre.tools.adapter import (
    ProcessResult,
    ToolAvailability,
    ToolCommand,
    probe_tool_version,
)
from vre.tools.registry import ToolCapability, create_default_tool_registry

_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_NSE_SELECTOR = re.compile(r"^[a-z0-9][a-z0-9_.-]*(?:,[a-z0-9][a-z0-9_.-]*)*$")
_PORT_SELECTOR = re.compile(r"^[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$")


def _duration_seconds(value: str) -> float | None:
    match = re.fullmatch(r"([1-9][0-9]*)(ms|s|m|h)", value)
    if match is None:
        return None
    amount, unit = int(match.group(1)), match.group(2)
    return amount / 1000 if unit == "ms" else amount * {
        "s": 1, "m": 60, "h": 3600,
    }[unit]


def _validate_additional_args(value: object) -> tuple[str, ...]:
    if not isinstance(value, str):
        raise ValueError("Nmap additional_args must be a JSON string array.")
    try:
        args = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError("Nmap additional_args must be a JSON string array.") from exc
    if (
        not isinstance(args, list)
        or len(args) > 64
        or any(
            not isinstance(item, str)
            or not item
            or len(item) > 1024
            or any(char.isspace() or ord(char) == 127 for char in item)
            for item in args
        )
        or sum(len(item) for item in args) > 8192
    ):
        raise ValueError("Nmap additional_args must contain up to 64 valid argv tokens.")
    forbidden = {
        "--", "-iL", "-iR", "--exclude", "--excludefile",
        "--resume", "--datadir", "--append-output",
    }
    for index, item in enumerate(args):
        if item in forbidden or item.startswith(("-o", "--output")):
            raise ValueError(
                f"Nmap additional_args cannot override APTT-managed target/output: {item}"
            )
        if not item.startswith("-") and (
            index == 0 or args[index - 1].startswith("-") is False
            or "=" in args[index - 1]
        ):
            raise ValueError(
                "Nmap additional_args must use option/value argv tokens; "
                "positional targets are managed by APTT."
            )
    return tuple(args)


class NmapAdapter:
    """Build validated Nmap commands and normalize their XML output."""

    def __init__(
        self,
        binary_name: str = "nmap",
        *,
        profile_store: ToolOptionProfileStore | None = None,
    ) -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("nmap")
        if capability is None:
            raise RuntimeError("Nmap capability is missing from the built-in registry.")
        self._capability = capability
        self._profile_store = profile_store or ToolOptionProfileStore()

    @property
    def capability(self) -> ToolCapability:
        return self._capability

    async def detect(self) -> ToolAvailability:
        return await probe_tool_version(
            self.binary_name,
            tool_id=self.capability.tool_id,
            version_args=("--version",),
            version_pattern=r"Nmap version\s+([0-9.]+)",
        )

    @staticmethod
    def normalize_target(target: str) -> str:
        value = target.strip()
        if (
            not value
            or len(value) > 253
            or any(char in value for char in "\r\n\x00,;")
            or "%" in value
        ):
            raise ValueError("Target must be one IP address, CIDR, or DNS hostname.")
        if "/" in value:
            try:
                return str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                raise ValueError(
                    "Target must be one IP address, CIDR, or DNS hostname."
                ) from None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            ascii_value = value.rstrip(".").encode("idna").decode("ascii").lower()
            labels = ascii_value.split(".")
            if (
                len(ascii_value) > 253
                or not labels
                or any(not _HOST_LABEL.fullmatch(label) for label in labels)
            ):
                raise ValueError(
                    "Target must be one IP address, CIDR, or DNS hostname."
                ) from None
            return ascii_value

    @staticmethod
    def _validate_target(target: str) -> str:
        """Backward-compatible alias for target normalization."""
        return NmapAdapter.normalize_target(target)

    def build_command(
        self, *, target: str, options: dict[str, object], executable_path: str | None = None
    ) -> ToolCommand:
        options = self._profile_store.resolve_options(self._capability, options)
        profile = options.get("profile", "quick_tcp")
        profile_args = {
            "quick_tcp": ("-sT", "-T2", "-F"),
            "top_tcp": ("-sT", "-T2", "--top-ports", "1000"),
            "syn_tcp": ("-sS", "-T2", "--top-ports", "1000"),
            "full_tcp": ("-sT", "-T2", "-p-"),
            "os_detection": ("-sS", "-T2", "--top-ports", "1000", "-O"),
            "nse": ("-sT", "-T2", "--top-ports", "1000"),
            "top_udp": (
                "-sU", "-sV", "--version-light", "-T2",
                "--max-retries", "2", "--top-ports", "100",
            ),
            "common_udp": (
                "-sU", "-sV", "--version-light", "-T2",
                "--max-retries", "1", "-p",
                "53,67,68,69,123,137,138,161,162,389,500,514,520,623,631,1434,1900,4500,5353,11211",
            ),
            "tcp_udp": ("-sT", "-sU", "-T2", "--top-ports", "100"),
        }
        if not isinstance(profile, str) or profile not in profile_args:
            raise ValueError(
                "Supported Nmap discovery profiles are quick_tcp, top_tcp, "
                "syn_tcp, full_tcp, os_detection, nse, top_udp, common_udp, and tcp_udp."
            )
        normalized_target = self.normalize_target(target)
        profile_options = profile_args[profile]
        if profile == "tcp_udp":
            protocols = options.get("protocols", "tcp,udp")
            selected = protocols.split(",") if isinstance(protocols, str) else []
            if (
                not selected
                or any(item not in {"tcp", "udp"} for item in selected)
                or len(set(selected)) != len(selected)
            ):
                raise ValueError("Combined Nmap protocols must be tcp, udp, or tcp,udp.")
            profile_options = (
                tuple(
                    flag
                    for protocol, flag in (("tcp", "-sT"), ("udp", "-sU"))
                    if protocol in selected
                )
                + ("-T2", "--max-retries", "1", "--top-ports", "100")
            )
        ports = options.get("ports")
        if ports is not None:
            if (
                not isinstance(ports, str)
                or len(ports) > 1024
                or not _PORT_SELECTOR.fullmatch(ports)
            ):
                raise ValueError(
                    "Nmap ports must be comma-separated numbers or ranges from 1 to 65535."
                )
            parsed_ranges = []
            for part in ports.split(","):
                bounds = part.split("-", maxsplit=1)
                start, end = int(bounds[0]), int(bounds[-1])
                if not 1 <= start <= end <= 65535:
                    raise ValueError(
                        "Nmap ports must use ordered ranges between 1 and 65535."
                    )
                parsed_ranges.append((start, end))
            parsed_ranges.sort()
            if any(
                current[0] <= previous[1]
                for previous, current in zip(parsed_ranges, parsed_ranges[1:], strict=False)
            ):
                raise ValueError("Nmap ports must not contain overlapping or repeated ranges.")
            profile_options = tuple(
                arg
                for index, arg in enumerate(profile_options)
                if not (
                    arg in {"-F", "-p-", "-p", "--top-ports"}
                    or (index > 0 and profile_options[index - 1] in {"-p", "--top-ports"})
                )
            ) + ("-p", ports)
        timing = options.get("timing", "T2")
        if not isinstance(timing, str) or timing not in {f"T{i}" for i in range(6)}:
            raise ValueError("Nmap timing must be one of T0, T1, T2, T3, T4, or T5.")
        profile_options = tuple(
            f"-{timing}" if arg.startswith("-T") and len(arg) == 3 else arg
            for arg in profile_options
        )
        retries = options.get("retries")
        if retries is not None:
            if type(retries) is int:
                retries = str(retries)
            if (
                not isinstance(retries, str)
                or not retries.isascii()
                or not retries.isdecimal()
                or not 0 <= int(retries) <= 10
            ):
                raise ValueError("Nmap retries must be an integer from 0 to 10.")
            profile_options = tuple(
                arg for index, arg in enumerate(profile_options)
                if not (
                    arg == "--max-retries"
                    or (index > 0 and profile_options[index - 1] == "--max-retries")
                )
            ) + ("--max-retries", retries)
        host_timeout = options.get("host_timeout")
        if host_timeout is not None:
            seconds = (
                _duration_seconds(host_timeout)
                if isinstance(host_timeout, str) else None
            )
            if seconds is None or seconds > 365 * 24 * 60 * 60:
                raise ValueError(
                    "Nmap host_timeout must be a positive duration no greater than 365 days."
                )
            profile_options = (*profile_options, "--host-timeout", host_timeout)
        scan_delay = options.get("scan_delay")
        if scan_delay is not None:
            seconds = (
                _duration_seconds(scan_delay)
                if isinstance(scan_delay, str) else None
            )
            if seconds is None or seconds > 365 * 24 * 60 * 60:
                raise ValueError(
                    "Nmap scan_delay must be a positive duration no greater than 365 days."
                )
            profile_options = (*profile_options, "--scan-delay", scan_delay)
        for key, flag, minimum, maximum in (
            ("max_rate", "--max-rate", 1, 1_000_000),
            ("source_port", "-g", 1, 65535),
        ):
            value = options.get(key)
            if value is not None:
                if isinstance(value, str) and value.isascii() and value.isdecimal():
                    value = int(value)
                if type(value) is not int or not minimum <= value <= maximum:
                    raise ValueError(
                        f"Nmap {key} must be an integer from {minimum} to {maximum}."
                    )
                profile_options = (*profile_options, flag, str(value))
        additional_args = options.get("additional_args")
        if additional_args is not None:
            profile_options = (
                *profile_options,
                *_validate_additional_args(additional_args),
            )
        arp_discovery = options.get("arp_discovery")
        if arp_discovery is not None and not isinstance(arp_discovery, bool):
            raise ValueError("Nmap arp_discovery must be a boolean or omitted.")
        if arp_discovery is True:
            profile_options = (*profile_options, "-PR")
        target_argument = normalized_target
        resolved_targets = options.get("resolved_targets")
        if resolved_targets is not None:
            if (
                not isinstance(resolved_targets, str)
                or not resolved_targets
                or len(resolved_targets) > 16384
            ):
                raise ValueError("Resolved Nmap targets must be a non-empty IP list.")
            addresses = resolved_targets.split(",")
            if len(addresses) > 256:
                raise ValueError("Nmap hostname resolution returned more than 256 addresses.")
            normalized_addresses = []
            for address in addresses:
                try:
                    parsed_address = ipaddress.ip_address(address)
                except ValueError as exc:
                    raise ValueError(
                        "Resolved Nmap targets must contain only IP addresses."
                    ) from exc
                normalized_addresses.append(str(parsed_address))
            if len(set(normalized_addresses)) != len(normalized_addresses):
                raise ValueError("Resolved Nmap target addresses must be unique.")
            try:
                ipaddress.ip_network(normalized_target, strict=False)
            except ValueError:
                target_argument = ",".join(normalized_addresses)
            else:
                raise ValueError("Resolved target addresses are only valid for DNS hostnames.")
        def selected(key: str) -> bool | None:
            value = options.get(key)
            if value is None:
                return None
            if isinstance(value, bool):
                return value
            raise ValueError(f"Nmap {key} must be a boolean or omitted.")

        service_version = selected("service_version")
        default_scripts = selected("default_scripts")
        os_detection = selected("os_detection")
        scripts_value = options.get("scripts")
        if default_scripts and scripts_value is not None:
            raise ValueError("Nmap -sC conflicts with a custom --script selector.")
        if profile == "nse" and scripts_value is None:
            scripts_value = "default,safe"
        if scripts_value is not None:
            if (
                not isinstance(scripts_value, str)
                or len(scripts_value) > 512
                or not _NSE_SELECTOR.fullmatch(scripts_value)
            ):
                raise ValueError(
                    "NSE scripts must be comma-separated Nmap categories "
                    "or script names."
                )
            profile_options = (*profile_options, "--script", scripts_value)
        for flag, enabled in (
            ("-sV", service_version),
            ("-sC", default_scripts),
            ("-O", os_detection),
        ):
            if enabled is True and flag not in profile_options:
                profile_options = (*profile_options, flag)
            elif enabled is False:
                profile_options = tuple(arg for arg in profile_options if arg != flag)
                if flag == "-sV":
                    profile_options = tuple(
                        arg for arg in profile_options if arg != "--version-light"
                    )
        return ToolCommand(
            executable=executable_path or self.binary_name,
            target=normalized_target,
            args=(
                *profile_options,
                "-oX",
                "-",
                "--reason",
                target_argument,
            ),
        )

    def build_service_detection_command(
        self,
        *,
        target: str,
        ports: tuple[int, ...] | list[int],
        resolved_targets: str | None = None,
        executable_path: str | None = None,
    ) -> ToolCommand:
        """Build a TCP version-detection command for authorized open ports."""
        normalized_target = self.normalize_target(target)
        target_argument = normalized_target
        try:
            ipaddress.ip_network(normalized_target, strict=False)
        except ValueError as exc:
            if resolved_targets is None:
                raise ValueError(
                    "Nmap service detection requires pinned IP addresses for hostnames."
                ) from exc
        else:
            if resolved_targets is not None:
                raise ValueError(
                    "Resolved target addresses are only valid for DNS hostnames."
                )
        if resolved_targets is not None:
            if not isinstance(resolved_targets, str) or not resolved_targets:
                raise ValueError("Resolved Nmap targets must be a non-empty IP list.")
            addresses = resolved_targets.split(",")
            if len(addresses) > 256:
                raise ValueError("Nmap hostname resolution returned more than 256 addresses.")
            normalized_addresses = []
            for address in addresses:
                try:
                    normalized_addresses.append(str(ipaddress.ip_address(address)))
                except ValueError as exc:
                    raise ValueError(
                        "Resolved Nmap targets must contain only IP addresses."
                    ) from exc
            if len(set(normalized_addresses)) != len(normalized_addresses):
                raise ValueError("Resolved Nmap target addresses must be unique.")
            target_argument = ",".join(normalized_addresses)
        if not ports or len(ports) > 65535:
            raise ValueError("Service detection requires between 1 and 65535 ports.")
        if any(
            isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            for port in ports
        ):
            raise ValueError("Service detection ports must be integers from 1 to 65535.")
        normalized_ports = tuple(sorted(set(ports)))
        if len(normalized_ports) != len(ports):
            raise ValueError("Service detection ports must be unique.")
        port_argument = ",".join(str(port) for port in normalized_ports)
        return ToolCommand(
            executable=executable_path or self.binary_name,
            target=normalized_target,
            args=(
                "-sT",
                "-sV",
                "--version-light",
                "-T2",
                "-p",
                port_argument,
                "-oX",
                "-",
                "--reason",
                target_argument,
            ),
        )

    @staticmethod
    def parse_output(
        result: ProcessResult, *, source_name: str = "nmap-adapter.xml"
    ) -> ParseResult:
        """Normalize successful XML output and retain source provenance metadata."""
        if result.exit_code != 0:
            raise ScanParseError(
                f"Nmap exited with status {result.exit_code}; output was not accepted."
            )
        try:
            raw_xml = result.stdout.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ScanParseError("Nmap XML output is not valid UTF-8.") from exc
        parsed = parse_nmap_xml(raw_xml)
        parsed.source_name = source_name
        parsed.source_sha256 = hashlib.sha256(result.stdout).hexdigest()
        if result.stderr:
            parsed.warnings.append(
                "Nmap wrote diagnostic output to stderr; inspect the retained process result."
            )
        return parsed
