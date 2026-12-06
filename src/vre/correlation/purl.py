"""Conservative Package URL canonicalization helpers."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode


def canonicalize_purl(value: str | None) -> str | None:
    """Canonicalize PURL type and qualifier ordering without weakening identity.

    Namespace, package name, version, qualifier values, and subpath remain
    case-sensitive and otherwise unchanged. Duplicate qualifier keys are
    rejected because collapsing them would make identity ambiguous.
    """
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None

    body, fragment_separator, fragment = value.partition("#")
    package, query_separator, query = body.partition("?")
    prefix, path_separator, path = package[4:].partition("/")
    if not prefix or not path_separator or not path:
        return None

    package_type = prefix.casefold()
    if re.fullmatch(r"[a-z][a-z0-9.+-]*", package_type) is None:
        return None

    qualifiers: list[tuple[str, str]] = []
    if query_separator and query:
        try:
            pairs = parse_qsl(
                query,
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=64,
            )
        except ValueError:
            return None
        seen: set[str] = set()
        for key, item in pairs:
            normalized_key = key.casefold()
            if (
                re.fullmatch(r"[a-z0-9._-]+", normalized_key) is None
                or normalized_key in seen
            ):
                return None
            seen.add(normalized_key)
            qualifiers.append((normalized_key, item))

    canonical = f"pkg:{package_type}/{path}"
    if qualifiers:
        canonical += "?" + urlencode(sorted(qualifiers))
    if fragment_separator:
        canonical += f"#{fragment}"
    return canonical
