"""Conservative CPE normalization helpers."""

from __future__ import annotations


def to_cpe23(value: str) -> str | None:
    """Convert a basic CPE 2.2 URI to CPE 2.3; reject ambiguous values."""
    candidate = value.strip()
    if candidate.startswith("cpe:2.3:"):
        parts = candidate.split(":")
        if len(parts) == 13 and parts[2] in {"a", "o", "h"}:
            return candidate
        return None
    if not candidate.startswith("cpe:/"):
        return None
    components = candidate[5:].split(":")
    if len(components) < 4 or len(components) > 11:
        return None
    if components[0] not in {"a", "o", "h"}:
        return None
    if any(not item or any(char.isspace() for char in item) for item in components):
        return None
    if components[1] == "*" or components[2] == "*" or components[3] == "*":
        return None
    components.extend(["*"] * (11 - len(components)))
    return "cpe:2.3:" + ":".join(components)
