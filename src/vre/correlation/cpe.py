"""Conservative CPE 2.3 parsing and NVD configuration evaluation."""

from __future__ import annotations

import re
from collections.abc import Sequence

_CPE_PARTS = 11
_NUMERIC_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_RANGE_FIELDS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)


def _split_escaped(value: str, separator: str = ":") -> list[str]:
    """Split a formatted CPE while preserving escaped separators."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            current.extend(("\\", char))
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == separator:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if escaped:
        return []
    parts.append("".join(current))
    return parts


def _unescape(value: str) -> str:
    """Remove CPE escaping without interpreting wildcard characters."""
    result: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            result.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            result.append(char)
    if escaped:
        return ""
    return "".join(result)


def parse_cpe23(value: str) -> tuple[str, ...] | None:
    """Parse a well-formed formatted-string CPE 2.3 into its 11 attributes."""
    parts = _split_escaped(value.strip())
    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    attributes = tuple(parts[2:])
    if len(attributes) != _CPE_PARTS or attributes[0] not in {"a", "o", "h"}:
        return None
    if any(not item for item in attributes):
        return None
    if any(any(char.isspace() for char in _unescape(item)) for item in attributes):
        return None
    return attributes


def to_cpe23(value: str) -> str | None:
    """Convert a basic CPE 2.2 URI to CPE 2.3; reject ambiguous values."""
    candidate = value.strip()
    if candidate.startswith("cpe:2.3:"):
        return candidate if parse_cpe23(candidate) is not None else None
    if not candidate.startswith("cpe:/"):
        return None
    components = candidate[5:].split(":")
    if len(components) < 4 or len(components) > _CPE_PARTS:
        return None
    if components[0] not in {"a", "o", "h"}:
        return None
    if any(not item or any(char.isspace() for char in item) for item in components):
        return None
    if components[1] == "*" or components[2] == "*" or components[3] == "*":
        return None
    components.extend(["*"] * (_CPE_PARTS - len(components)))
    normalized = "cpe:2.3:" + ":".join(components)
    return normalized if parse_cpe23(normalized) is not None else None


def _compare_numeric_versions(left: str, right: str) -> int | None:
    """Compare dotted numeric versions; return None for vendor-specific syntax."""
    if not _NUMERIC_VERSION.fullmatch(left) or not _NUMERIC_VERSION.fullmatch(right):
        return None
    left_parts = [int(item) for item in left.split(".")]
    right_parts = [int(item) for item in right.split(".")]
    width = max(len(left_parts), len(right_parts))
    left_parts.extend([0] * (width - len(left_parts)))
    right_parts.extend([0] * (width - len(right_parts)))
    if left_parts < right_parts:
        return -1
    if left_parts > right_parts:
        return 1
    return 0


def _component_matches(criteria: str, target: str) -> bool | None:
    """Compare one CPE attribute using conservative ANY/NA/equality semantics."""
    if criteria == "*":
        return True
    if criteria == "-":
        return target == "-"
    if "*" in criteria or "*" in target:
        return None
    return _unescape(criteria).casefold() == _unescape(target).casefold()


def cpe_match_result(
    criteria: str,
    target: str,
    *,
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None,
) -> bool | None:
    """Evaluate one NVD CPE match criterion against one target CPE.

    True means the target satisfies this individual criterion, False means it
    does not, and None means the available CPE/version syntax is ambiguous.
    This does not evaluate sibling dependencies in a complete NVD configuration.
    """
    criterion_parts = parse_cpe23(criteria)
    target_parts = parse_cpe23(target)
    if criterion_parts is None or target_parts is None:
        return None

    for index, (criterion, actual) in enumerate(
        zip(criterion_parts, target_parts, strict=True)
    ):
        if index == 3:
            continue
        matched = _component_matches(criterion, actual)
        if matched is not True:
            return matched

    target_version = _unescape(target_parts[3])
    criterion_version = _unescape(criterion_parts[3])
    range_values = (
        version_start_including,
        version_start_excluding,
        version_end_including,
        version_end_excluding,
    )

    if any(value is not None for value in range_values):
        if target_version in {"*", "-"}:
            return None
        if criterion_version not in {"*"} and criterion_version != target_version:
            return False
        if version_start_including is not None:
            compared = _compare_numeric_versions(target_version, version_start_including)
            if compared is None:
                return None
            if compared < 0:
                return False
        if version_start_excluding is not None:
            compared = _compare_numeric_versions(target_version, version_start_excluding)
            if compared is None:
                return None
            if compared <= 0:
                return False
        if version_end_including is not None:
            compared = _compare_numeric_versions(target_version, version_end_including)
            if compared is None:
                return None
            if compared > 0:
                return False
        if version_end_excluding is not None:
            compared = _compare_numeric_versions(target_version, version_end_excluding)
            if compared is None:
                return None
            if compared >= 0:
                return False
        return True

    return _component_matches(criterion_version, target_version)


def evaluate_cpe_match(match: dict[str, object], target_cpe: str) -> bool | None:
    """Evaluate the supported fields of one NVD cpeMatch object."""
    criteria = match.get("criteria")
    if not isinstance(criteria, str):
        return None
    values: dict[str, str | None] = {}
    for field in _RANGE_FIELDS:
        value = match.get(field)
        values[field] = value if isinstance(value, str) else None
    return cpe_match_result(
        criteria,
        target_cpe,
        version_start_including=values["versionStartIncluding"],
        version_start_excluding=values["versionStartExcluding"],
        version_end_including=values["versionEndIncluding"],
        version_end_excluding=values["versionEndExcluding"],
    )


def _tri_and(values: Sequence[bool | None]) -> bool | None:
    if not values:
        return None
    if any(value is False for value in values):
        return False
    if all(value is True for value in values):
        return True
    return None


def _tri_or(values: Sequence[bool | None]) -> bool | None:
    if not values:
        return None
    if any(value is True for value in values):
        return True
    if all(value is False for value in values):
        return False
    return None


def _tri_not(value: bool | None) -> bool | None:
    if value is None:
        return None
    return not value


def _evaluate_match_for_inventory(
    match: dict[str, object],
    target_cpes: Sequence[str],
    *,
    inventory_complete: bool,
) -> bool | None:
    results = [evaluate_cpe_match(match, cpe) for cpe in target_cpes]
    if any(result is True for result in results):
        return True
    if any(result is None for result in results):
        return None
    if inventory_complete and results:
        return False
    # A missing CPE may simply mean that the host inventory is incomplete.
    return None


def _evaluate_node(
    node: object,
    target_cpes: Sequence[str],
    *,
    inventory_complete: bool,
) -> bool | None:
    if not isinstance(node, dict):
        return None

    operator = node.get("operator")
    if operator not in {"AND", "OR"}:
        return None

    terms: list[bool | None] = []
    matches = node.get("cpeMatch", [])
    if isinstance(matches, list):
        for match in matches:
            if isinstance(match, dict):
                terms.append(
                    _evaluate_match_for_inventory(
                        match,
                        target_cpes,
                        inventory_complete=inventory_complete,
                    )
                )

    children = node.get("children", [])
    if isinstance(children, list):
        terms.extend(
            _evaluate_node(
                child,
                target_cpes,
                inventory_complete=inventory_complete,
            )
            for child in children
        )

    result = _tri_and(terms) if operator == "AND" else _tri_or(terms)
    if node.get("negate") is True:
        return _tri_not(result)
    return result


def evaluate_nvd_configurations(
    configurations: object,
    target_cpes: Sequence[str],
    *,
    inventory_complete: bool = False,
) -> bool | None:
    """Evaluate NVD configuration trees against a CPE inventory.

    Returns True when at least one complete configuration is satisfied,
    False only when a complete inventory proves every configuration false,
    and None when the available evidence is insufficient or ambiguous.
    """
    if not isinstance(configurations, list) or not configurations:
        return None

    configuration_results: list[bool | None] = []
    for configuration in configurations:
        if not isinstance(configuration, dict):
            configuration_results.append(None)
            continue
        nodes = configuration.get("nodes", [])
        if not isinstance(nodes, list) or not nodes:
            configuration_results.append(None)
            continue

        node_results = [
            _evaluate_node(
                node,
                target_cpes,
                inventory_complete=inventory_complete,
            )
            for node in nodes
        ]
        operator = configuration.get("operator", "OR")
        if operator == "AND":
            result = _tri_and(node_results)
        elif operator == "OR":
            result = _tri_or(node_results)
        else:
            result = None
        if configuration.get("negate") is True:
            result = _tri_not(result)
        configuration_results.append(result)

    return _tri_or(configuration_results)


def collect_cpe_match_results(
    configurations: object,
    target_cpe: str,
) -> list[tuple[str, bool, bool | None]]:
    """Collect criterion-level evidence without flattening configuration logic."""
    results: list[tuple[str, bool, bool | None]] = []

    def visit_node(node: object) -> None:
        if not isinstance(node, dict):
            return
        matches = node.get("cpeMatch", [])
        if isinstance(matches, list):
            for item in matches:
                if not isinstance(item, dict):
                    continue
                criteria = item.get("criteria")
                if not isinstance(criteria, str):
                    continue
                vulnerable = item.get("vulnerable") is True
                result = evaluate_cpe_match(item, target_cpe)
                if result is not False:
                    results.append((criteria, vulnerable, result))
        children = node.get("children", [])
        if isinstance(children, list):
            for child in children:
                visit_node(child)

    if isinstance(configurations, list):
        for configuration in configurations:
            if not isinstance(configuration, dict):
                continue
            nodes = configuration.get("nodes", [])
            if isinstance(nodes, list):
                for node in nodes:
                    visit_node(node)
    return results
