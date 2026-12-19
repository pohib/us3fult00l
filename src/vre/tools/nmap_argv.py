"""Validated argv-only support for operator-supplied Nmap arguments."""

from __future__ import annotations

import json
import re

_VALUE_FLAGS = {
    "-D", "-e", "-g", "-p", "-S",
    "--data-length", "--datadir", "--dns-servers", "--exclude", "--excludefile",
    "--exclude-ports", "--interface",
    "--initial-rtt-timeout", "--max-hostgroup", "--max-parallelism",
    "--max-rate", "--max-retries", "--max-rtt-timeout", "--max-scan-delay",
    "--spoof-mac",
    "--min-hostgroup", "--min-parallelism", "--min-rate", "--min-rtt-timeout",
    "--mtu", "--port-ratio", "--proxies", "--scan-delay", "--scanflags",
    "--script", "--script-args", "--source-port", "--top-ports", "--ttl",
    "--version-intensity", "--host-timeout",
}
_FORBIDDEN_FLAGS = {
    "--", "-iL", "-iR", "--resume", "--append-output",
}
MAX_NMAP_DURATION_MS = 2**53 - 1


def nmap_duration_milliseconds(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"([1-9][0-9]*)(ms|s|m|h)", value)
    if match is None:
        return None
    amount, unit = int(match.group(1)), match.group(2)
    multiplier = {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000}[unit]
    return amount * multiplier


def validate_nmap_additional_args(value: object) -> tuple[str, ...]:
    """Parse additional Nmap tokens without permitting target/output replacement.

    Tokens are passed to subprocess argv directly, never through a shell; spaces
    and shell metacharacters inside one JSON token remain ordinary argument data.
    Options that take values are explicit so a stray positional token cannot
    silently add another scan target.
    """
    if not isinstance(value, str):
        raise ValueError("Nmap additional_args must be a JSON string array.")
    try:
        args = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError("Nmap additional_args must be a JSON string array.") from exc
    if (
        not isinstance(args, list)
        or sum(len(item) + 3 for item in args if isinstance(item, str)) > 32767
        or any(
            not isinstance(item, str)
            or not item
            or len(item) > 32767
            or any(ord(char) < 32 or ord(char) == 127 for char in item)
            for item in args
        )
    ):
        raise ValueError(
            "Nmap additional_args must contain valid argv tokens within the "
            "platform command-line size limit."
        )

    index = 0
    while index < len(args):
        token = args[index]
        option = token.split("=", 1)[0]
        if (
            not token.startswith("-")
            or option in _FORBIDDEN_FLAGS
            or token.startswith(("-iL", "-iR", "-o", "--output"))
        ):
            raise ValueError(
                "Nmap additional_args cannot add positional targets or override "
                f"APTT-managed target/output arguments: {token}"
            )
        if "=" in token or token not in _VALUE_FLAGS:
            index += 1
            continue
        if index + 1 >= len(args) or args[index + 1].startswith("-"):
            raise ValueError(
                f"Nmap additional_args option {token} requires a separate value."
            )
        index += 2
    return tuple(args)
