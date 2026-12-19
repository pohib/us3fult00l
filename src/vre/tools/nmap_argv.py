"""Validated argv-only support for operator-supplied Nmap arguments."""

from __future__ import annotations

import json

_VALUE_FLAGS = {
    "-D", "-e", "-g", "-p", "-S",
    "--data-length", "--dns-servers", "--exclude-ports", "--interface",
    "--initial-rtt-timeout", "--max-hostgroup", "--max-parallelism",
    "--max-rate", "--max-retries", "--max-rtt-timeout", "--max-scan-delay",
    "--min-hostgroup", "--min-parallelism", "--min-rate", "--min-rtt-timeout",
    "--mtu", "--port-ratio", "--proxies", "--scan-delay", "--scanflags",
    "--script", "--script-args", "--source-port", "--top-ports", "--ttl",
    "--version-intensity", "--host-timeout",
}
_FORBIDDEN_FLAGS = {
    "--", "-iL", "-iR", "--exclude", "--excludefile",
    "--resume", "--datadir", "--append-output",
}


def validate_nmap_additional_args(value: object) -> tuple[str, ...]:
    """Parse additional Nmap tokens without permitting target/output replacement.

    Tokens are passed to subprocess argv directly, never through a shell. Options
    that take values are explicit so a stray positional token cannot silently add
    another scan target.
    """
    if not isinstance(value, str):
        raise ValueError("Nmap additional_args must be a JSON string array.")
    try:
        args = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError("Nmap additional_args must be a JSON string array.") from exc
    if (
        not isinstance(args, list)
        or len(args) > 64
        or sum(len(item) for item in args if isinstance(item, str)) > 8192
        or any(
            not isinstance(item, str)
            or not item
            or len(item) > 1024
            or any(char.isspace() or ord(char) == 127 for char in item)
            for item in args
        )
    ):
        raise ValueError("Nmap additional_args must contain up to 64 valid argv tokens.")

    index = 0
    while index < len(args):
        token = args[index]
        if (
            not token.startswith("-")
            or token in _FORBIDDEN_FLAGS
            or token.startswith(("-o", "--output"))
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
