from __future__ import annotations

from vre.core.models import ComponentAdvisory, ComponentAffectedPackage, ComponentFingerprint
from vre.correlation.ghsa_applicability import evaluate_ghsa_advisory


def _component(version: str, *, ecosystem: str = "npm") -> ComponentFingerprint:
    return ComponentFingerprint(
        name="example",
        version=version,
        purl=f"pkg:{'npm' if ecosystem == 'npm' else 'pypi'}/example@{version}",
        ecosystem=ecosystem,
        source_format="cyclonedx",
    )


def _advisory(expression: str, *, name: str = "example", ecosystem: str = "npm"):
    return ComponentAdvisory(
        source="GitHub Security Advisories",
        advisory_id="GHSA-ABCD-1234-EFGH",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem=ecosystem,
                name=name,
                ranges=[{
                    "type": "GHSA",
                    "vulnerable_version_range": expression,
                    "first_patched_version": "2.0.0",
                }],
            )
        ],
    )


def test_ghsa_numeric_range_marks_matching_npm_component_affected() -> None:
    status, reason = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0, < 2.0.0"), _component("1.5.0")
    )
    assert status == "affected"
    assert "satisfies" in reason


def test_ghsa_numeric_range_excludes_first_patched_boundary() -> None:
    status, reason = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0, < 2.0.0"), _component("2.0.0")
    )
    assert status == "not_affected"
    assert "outside all supported" in reason


def test_ghsa_pypi_range_uses_exact_purl_ecosystem() -> None:
    status, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0, < 2.0", ecosystem="pip"),
        _component("1.5", ecosystem="PyPI"),
    )
    assert status == "affected"


def test_ghsa_wrong_package_or_ecosystem_remains_unknown() -> None:
    wrong_name, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0, < 2.0.0", name="other"),
        _component("1.5.0"),
    )
    wrong_ecosystem, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0, < 2.0.0", ecosystem="pip"),
        _component("1.5.0"),
    )
    assert wrong_name == "unknown"
    assert wrong_ecosystem == "unknown"


def test_ghsa_unsupported_version_and_range_syntax_remain_unknown() -> None:
    unsupported_version, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0, < 2.0.0"), _component("1.5.0-beta.1")
    )
    unsupported_range, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0 || *"), _component("1.5.0")
    )
    assert unsupported_version == "unknown"
    assert unsupported_range == "unknown"


def test_ghsa_missing_exact_component_version_remains_unknown() -> None:
    component = ComponentFingerprint(
        name="example",
        purl="pkg:npm/example",
        ecosystem="npm",
        source_format="cyclonedx",
    )
    status, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0.0, < 2.0.0"), component
    )
    assert status == "unknown"


def test_ghsa_maps_python_ecosystem_alias_to_pypi_purl() -> None:
    component = ComponentFingerprint(
        name="example",
        version="1.5",
        purl="pkg:pypi/example@1.5",
        ecosystem="Python",
        source_format="cyclonedx",
    )
    status, _ = evaluate_ghsa_advisory(
        _advisory(">= 1.0, < 2.0", ecosystem="pip"), component
    )
    assert status == "affected"
