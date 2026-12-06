from __future__ import annotations

import pytest

from vre.core.models import ComponentAdvisory, ComponentAffectedPackage, ComponentFingerprint
from vre.correlation.osv_applicability import evaluate_osv_advisory


def _component(version: str = "1.5.0") -> ComponentFingerprint:
    return ComponentFingerprint(
        name="example", version=version, purl=f"pkg:npm/example@{version}",
        ecosystem="npm", source_format="cyclonedx",
    )


def _advisory(
    *, ranges: list[dict[str, object]] | None = None,
    versions: list[str] | None = None, package_purl: str | None = None,
    ecosystem: str = "npm",
) -> ComponentAdvisory:
    return ComponentAdvisory(
        advisory_id="GHSA-example", queried_purl="pkg:npm/example@1.5.0",
        queried_version="1.5.0",
        affected_packages=[ComponentAffectedPackage(
            ecosystem=ecosystem, name="example", purl=package_purl,
            ranges=ranges or [], versions=versions or [],
        )],
    )


def test_osv_explicit_version_match_is_affected() -> None:
    status, reason = evaluate_osv_advisory(_advisory(versions=["1.5.0", "1.5.1"]), _component())
    assert status == "affected"
    assert "explicitly listed" in reason


def test_osv_fixed_event_is_exclusive() -> None:
    advisory = _advisory(ranges=[{
        "type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
    }])
    assert evaluate_osv_advisory(advisory, _component("1.9.9"))[0] == "affected"
    assert evaluate_osv_advisory(advisory, _component("2.0.0"))[0] == "not_affected"


def test_osv_last_affected_is_inclusive_and_limit_is_exclusive() -> None:
    last_affected = _advisory(ranges=[{
        "type": "SEMVER",
        "events": [{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}],
    }])
    limit = _advisory(ranges=[{
        "type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"limit": "2.0.0"}],
    }])
    assert evaluate_osv_advisory(last_affected, _component("2.0.0"))[0] == "affected"
    assert evaluate_osv_advisory(limit, _component("2.0.0"))[0] == "not_affected"


def test_osv_multiple_introduced_fixed_intervals_are_evaluated() -> None:
    advisory = _advisory(ranges=[{
        "type": "SEMVER",
        "events": [
            {"introduced": "1.0.0"}, {"fixed": "1.2.0"},
            {"introduced": "1.4.0"}, {"fixed": "1.6.0"},
        ],
    }])
    assert evaluate_osv_advisory(advisory, _component("1.3.0"))[0] == "not_affected"
    assert evaluate_osv_advisory(advisory, _component("1.5.0"))[0] == "affected"


def test_osv_exact_package_identity_is_required() -> None:
    advisory = _advisory(versions=["1.5.0"], package_purl="pkg:npm/other-package")
    status, reason = evaluate_osv_advisory(advisory, _component())
    assert status == "unknown"
    assert "no affected-package identity" in reason


@pytest.mark.parametrize("version", ["1.5.0-beta.1", "v1.5.0", "latest", "1.5"])
def test_osv_unsupported_semver_is_unknown(version: str) -> None:
    advisory = _advisory(ranges=[{
        "type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
    }])
    status, reason = evaluate_osv_advisory(advisory, _component(version))
    assert status == "unknown"
    assert "not supported safely" in reason


def test_osv_without_version_is_unknown() -> None:
    component = ComponentFingerprint(
        name="example", purl="pkg:npm/example", ecosystem="npm", source_format="cyclonedx",
    )
    status, reason = evaluate_osv_advisory(_advisory(versions=["1.5.0"]), component)
    assert status == "unknown"
    assert "no exact version" in reason



@pytest.mark.parametrize(
    ("component_purl", "affected_purl", "expected"),
    [
        (
            "pkg:deb/debian/openssl@3.0.2?arch=amd64",
            "pkg:deb/debian/openssl?arch=amd64",
            "affected",
        ),
        (
            "pkg:deb/debian/openssl@3.0.2?arch=amd64",
            "pkg:deb/debian/openssl?arch=arm64",
            "unknown",
        ),
        (
            "pkg:generic/library@1.2.3#src/core",
            "pkg:generic/library#src/core",
            "affected",
        ),
        (
            "pkg:generic/library@1.2.3#src/core",
            "pkg:generic/library#src/cli",
            "unknown",
        ),
    ],
)
def test_osv_purl_identity_preserves_qualifiers_and_subpath(
    component_purl: str, affected_purl: str, expected: str
) -> None:
    component = ComponentFingerprint(
        name="library",
        version="1.2.3" if "generic" in component_purl else "3.0.2",
        purl=component_purl,
        ecosystem="Debian" if "deb" in component_purl else "generic",
        source_format="cyclonedx",
    )
    advisory = _advisory(
        versions=[component.version],
        package_purl=affected_purl,
        ecosystem=component.ecosystem or "generic",
    )
    assert evaluate_osv_advisory(advisory, component)[0] == expected


def test_osv_explicit_component_version_must_match_versioned_purl() -> None:
    component = ComponentFingerprint(
        name="example",
        version="1.5.1",
        purl="pkg:npm/example@1.5.0",
        ecosystem="npm",
        source_format="cyclonedx",
    )
    status, reason = evaluate_osv_advisory(
        _advisory(versions=["1.5.1"]), component
    )
    assert status == "unknown"
    assert "no exact version" in reason



@pytest.mark.parametrize(
    ("version", "introduced", "fixed", "expected"),
    [
        ("1.0~rc2-1", "1.0~rc1-1", "1.0-1", "affected"),
        ("1.0-1", "1.0~rc1-1", "1.0-1", "not_affected"),
        ("1:1.0-1", "2.0-1", "3.0-1", "not_affected"),
        ("1.0-2", "1.0-1", "1.0-3", "affected"),
    ],
)
def test_debian_ecosystem_ranges_use_dpkg_version_order(
    version: str, introduced: str, fixed: str, expected: str
) -> None:
    component = ComponentFingerprint(
        name="openssl",
        version=version,
        purl=f"pkg:deb/debian/openssl@{version}?distro=debian-12",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="DSA-example",
        queried_version=version,
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Debian",
                name="openssl",
                ranges=[{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": introduced}, {"fixed": fixed}],
                }],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == expected


def test_debian_ecosystem_range_rejects_malformed_version() -> None:
    component = ComponentFingerprint(
        name="openssl",
        version="1.0/invalid",
        purl="pkg:deb/debian/openssl?distro=debian-12",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="DSA-example",
        queried_version="1.0/invalid",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Debian",
                name="openssl",
                ranges=[{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "1.0-1"}, {"fixed": "2.0-1"}],
                }],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == "unknown"



def test_debian_and_ubuntu_package_ecosystems_do_not_cross_match() -> None:
    component = ComponentFingerprint(
        name="openssl",
        version="1.2.3-1",
        purl="pkg:deb/ubuntu/openssl@1.2.3-1?distro=ubuntu-22.04",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="DSA-example",
        queried_version="1.2.3-1",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Debian",
                name="openssl",
                versions=["1.2.3-1"],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == "unknown"
