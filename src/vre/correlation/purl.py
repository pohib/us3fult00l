"""Conservative Package URL canonicalization helpers."""

from __future__ import annotations

import re
from urllib.parse import quote, unquote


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
        raw_pairs = query.split("&")
        if len(raw_pairs) > 64:
            return None
        seen: set[str] = set()
        for raw_pair in raw_pairs:
            raw_key, separator, raw_value = raw_pair.partition("=")
            if not separator:
                return None
            if re.search(r"%(?![0-9a-fA-F]{2})", raw_key + raw_value):
                return None
            try:
                key = unquote(raw_key, errors="strict")
                item = unquote(raw_value, errors="strict")
            except UnicodeDecodeError:
                return None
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
        encoded = "&".join(
            f"{quote(key, safe='-._~')}={quote(item, safe='-._~')}"
            for key, item in sorted(qualifiers)
        )
        canonical += "?" + encoded
    if fragment_separator:
        canonical += f"#{fragment}"
    return canonical
