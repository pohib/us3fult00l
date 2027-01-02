"""Conservative GitHub Security Advisory applicability for exact SBOM components."""

from __future__ import annotations

import re

from vre.core.models import ComponentAdvisory, ComponentFingerprint
from vre.correlation.osv_applicability import (
    _PURL_ECOSYSTEMS,
    Applicability,
    _compare_versions,
    _component_version,
    _purl_parts,
)

_ECOSYSTEM_ALIASES = {
    "pip": "pypi",
    "pypi": "pypi",
    "python": "pypi",
    "npm": "npm",
    "node.js": "npm",
    "nodejs": "npm",
    "rust": "crates.io",
    "cargo": "crates.io",
    "crates.io": "crates.io",
    "go": "golang",
    "golang": "golang",
    "rubygems": "gem",
    "gem": "gem",
    "nuget": "nuget",
    "maven": "maven",
}
_CONSTRAINT = re.compile(r"^(>=|<=|>|<|==|=)\s*([0-9]+(?:\.[0-9]+)*)$")


def _ecosystem(component: ComponentFingerprint) -> str | None:
    purl_type, _ = _purl_parts(component.purl)
    explicit = component.ecosystem.strip().casefold() if component.ecosystem else ""
    raw = explicit or _PURL_ECOSYSTEMS.get(purl_type or "", "")
    return _ECOSYSTEM_ALIASES.get(raw.casefold())


def _package_matches(
    package_ecosystem: str, package_name: str, component: ComponentFingerprint
) -> bool:
    expected_ecosystem = _ecosystem(component)
    if expected_ecosystem is None:
        return False
    actual_ecosystem = _ECOSYSTEM_ALIASES.get(package_ecosystem.strip().casefold())
    if actual_ecosystem != expected_ecosystem:
        return False
    _, purl_name = _purl_parts(component.purl)
    expected_names = {component.name.strip().casefold()}
    if purl_name:
        expected_names.add(purl_name.casefold())
    return package_name.strip().casefold() in expected_names


def _range_contains(expression: str, version: str, ecosystem: str) -> bool | None:
    """Evaluate only simple numeric comparator sets; unsupported syntax remains unknown."""
    if not expression or len(expression) > 512 or len(version) > 256:
        return None
    alternatives = expression.split("||")
    if len(alternatives) > 20:
        return None
    alternative_results: list[bool | None] = []
    for alternative in alternatives:
        constraints = [item.strip() for item in alternative.split(",")]
        if not constraints or len(constraints) > 20:
            return None
        matches: list[bool] = []
        for constraint in constraints:
            parsed = _CONSTRAINT.fullmatch(constraint)
            if parsed is None:
                return None
            operator, boundary = parsed.groups()
            comparison = _compare_versions(version, boundary, ecosystem, "ECOSYSTEM")
            if comparison is None:
                return None
            matches.append({
                ">=": comparison >= 0,
                ">": comparison > 0,
                "<=": comparison <= 0,
                "<": comparison < 0,
                "=": comparison == 0,
                "==": comparison == 0,
            }[operator])
        alternative_results.append(all(matches))
    if any(result is True for result in alternative_results):
        return True
    if all(result is False for result in alternative_results):
        return False
    return None


def evaluate_ghsa_advisory(
    advisory: ComponentAdvisory, component: ComponentFingerprint
) -> tuple[Applicability, str]:
    """Assess one GHSA against one component without guessing unsupported version syntax."""
    version = _component_version(component)
    if version is None:
        return "unknown", "The SBOM component has no exact, internally consistent version."
    matching = [
        package
        for package in advisory.affected_packages
        if package.ecosystem
        and package.name
        and _package_matches(package.ecosystem, package.name, component)
    ]
    if not matching:
        return "unknown", (
            "GitHub Advisory has no affected-package identity that matches this component "
            "and ecosystem exactly."
        )
    results: list[bool | None] = []
    supported_ecosystem = _ecosystem(component)
    if supported_ecosystem is None:
        return "unknown", "The component ecosystem has no supported GitHub range comparator."
    for package in matching:
        if not package.ranges:
            results.append(None)
            continue
        package_results: list[bool | None] = []
        for range_record in package.ranges:
            expression = range_record.get("vulnerable_version_range")
            if not isinstance(expression, str):
                package_results.append(None)
            else:
                package_results.append(
                    _range_contains(expression, version, supported_ecosystem)
                )
        if any(result is True for result in package_results):
            results.append(True)
        elif package_results and all(result is False for result in package_results):
            results.append(False)
        else:
            results.append(None)
    if any(result is True for result in results):
        return "affected", (
            f"Exact package name/ecosystem matched and version {version} satisfies "
            "a supported GitHub Security Advisory vulnerable-version range."
        )
    if results and all(result is False for result in results):
        return "not_affected", (
            f"Exact package name/ecosystem matched, but version {version} is outside "
            "all supported published GitHub Security Advisory ranges."
        )
    return "unknown", (
        "Package identity matched, but the advisory range syntax or version semantics "
        "are not supported safely."
    )
