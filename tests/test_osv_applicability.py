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




@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.0_alpha1", "1.0_beta1", -1),
        ("1.0_rc1", "1.0", -1),
        ("1.0", "1.0_cvs1", -1),
        ("1.0-r1", "1.0-r2", -1),
        ("1.0.2-r0", "1.0.10-r0", -1),
        ("1.0.02-r0", "1.0.2-r0", -1),
        ("1.0/invalid", "1.0", None),
        ("1.0_RC1", "1.0", None),
    ],
)
def test_apk_version_compare_uses_apk_tools_token_order(
    left: str, right: str, expected: int | None
) -> None:
    from vre.correlation.osv_applicability import _apk_version_compare

    assert _apk_version_compare(left, right) == expected


@pytest.mark.parametrize(
    ("version", "introduced", "fixed", "expected"),
    [
        ("1.2.3-r4", "1.2.3-r0", "1.2.3-r5", "affected"),
        ("1.2.3-r5", "1.2.3-r0", "1.2.3-r5", "not_affected"),
        ("1.2.3_rc1-r0", "1.2.3_rc1-r0", "1.2.3-r0", "affected"),
    ],
)
def test_alpine_ecosystem_ranges_use_release_bound_apk_versions(
    version: str, introduced: str, fixed: str, expected: str
) -> None:
    component = ComponentFingerprint(
        name="openssl",
        version=version,
        purl=(
            f"pkg:apk/alpine/openssl@{version}"
            "?arch=x86_64&distro=alpine-3.20.2"
        ),
        ecosystem="Alpine:v3.20",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="ALPINE-example",
        queried_version=version,
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Alpine:v3.20",
                name="openssl",
                purl="pkg:apk/alpine/openssl?arch=source",
                ranges=[{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": introduced}, {"fixed": fixed}],
                }],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == expected


def test_alpine_release_mismatch_and_unqualified_purl_remain_unknown() -> None:
    component = ComponentFingerprint(
        name="openssl",
        version="1.2.3-r4",
        purl="pkg:apk/alpine/openssl@1.2.3-r4?arch=x86_64&distro=alpine-3.21.1",
        ecosystem="Alpine:v3.20",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="ALPINE-example",
        queried_version="1.2.3-r4",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Alpine:v3.20",
                name="openssl",
                ranges=[{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "1.0-r0"}, {"fixed": "2.0-r0"}],
                }],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == "unknown"

    unqualified = component.model_copy(update={
        "purl": "pkg:apk/alpine/openssl@1.2.3-r4?arch=x86_64",
        "ecosystem": "Alpine",
    })
    assert evaluate_osv_advisory(advisory, unqualified)[0] == "unknown"



@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.0~rc1", "1.0", -1),
        ("1.0^git1", "1.0", 1),
        ("1.0^git1", "1.0.1", -1),
        ("1.0", "1.0.0", -1),
        ("1.0010", "1.9", 1),
        ("1.0", "1.0", 0),
        ("1.0/invalid", "1.0", None),
    ],
)
def test_rpm_label_compare_matches_rpmvercmp_ordering(
    left: str, right: str, expected: int | None
) -> None:
    from vre.correlation.osv_applicability import _rpm_label_compare

    assert _rpm_label_compare(left, right) == expected


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1:1.0-1.el9", "0:99.0-99.el9", 1),
        ("0:1.0~rc1-1.el9", "1.0-1.el9", -1),
        ("1.0-2.el9", "1.0-1.el9", 1),
        ("1.0", "1.0-1.el9", -1),
        ("1.0-1.el9", "1.0-1.el9", 0),
        ("1:1.0-1.el9", "bad:1.0-1.el9", None),
    ],
)
def test_rpm_evr_compare_includes_epoch_version_and_release(
    left: str, right: str, expected: int | None
) -> None:
    from vre.correlation.osv_applicability import _rpm_evr_compare

    assert _rpm_evr_compare(left, right) == expected


@pytest.mark.parametrize(
    ("version", "epoch", "fixed", "expected"),
    [
        ("1.2.3-4.el9", "1", "2:1.2.3-4.el9", "affected"),
        ("1.2.3-4.el9", "2", "2:1.2.3-4.el9", "not_affected"),
        ("1.2.3-5.el9", "2", "2:1.2.3-4.el9", "not_affected"),
    ],
)
def test_rocky_linux_osv_ranges_use_release_bound_rpm_evr(
    version: str, epoch: str, fixed: str, expected: str
) -> None:
    component = ComponentFingerprint(
        name="openssl",
        version=version,
        purl=(
            f"pkg:rpm/rocky-linux/openssl@{version}"
            f"?arch=x86_64&epoch={epoch}&distro=rocky-9"
        ),
        ecosystem="Rocky Linux:9",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="RLSA-example",
        queried_version=version,
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Rocky Linux:9",
                name="openssl",
                purl="pkg:rpm/rocky-linux/openssl?arch=source",
                ranges=[{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": fixed}],
                }],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == expected



def test_rpm_explicit_versions_compare_epoch_as_zero_when_omitted() -> None:
    component = ComponentFingerprint(
        name="openssl",
        version="1.2.3-4.el9",
        purl=(
            "pkg:rpm/rocky-linux/openssl@1.2.3-4.el9"
            "?arch=x86_64&distro=rocky-9"
        ),
        ecosystem="Rocky Linux:9",
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="RLSA-example",
        queried_version="1.2.3-4.el9",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Rocky Linux:9",
                name="openssl",
                purl="pkg:rpm/rocky-linux/openssl?arch=source",
                versions=["1.2.3-4.el9"],
            )
        ],
    )
    assert evaluate_osv_advisory(advisory, component)[0] == "affected"



def test_rpm_release_mismatch_and_red_hat_product_stream_require_explicit_scope() -> None:
    rocky = ComponentFingerprint(
        name="openssl",
        version="1.2.3-4.el9",
        purl=(
            "pkg:rpm/rocky-linux/openssl@1.2.3-4.el9"
            "?arch=x86_64&distro=rocky-8"
        ),
        ecosystem="Rocky Linux:9",
        source_format="cyclonedx",
    )
    rocky_advisory = ComponentAdvisory(
        advisory_id="RLSA-example",
        queried_version="1.2.3-4.el9",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Rocky Linux:9",
                name="openssl",
                purl="pkg:rpm/rocky-linux/openssl",
                versions=["1.2.3-4.el9"],
            )
        ],
    )
    assert evaluate_osv_advisory(rocky_advisory, rocky)[0] == "unknown"

    unscoped_redhat = ComponentFingerprint(
        name="openssl",
        version="1.2.3-4.el9",
        purl="pkg:rpm/redhat/openssl@1.2.3-4.el9?arch=x86_64&epoch=0",
        source_format="cyclonedx",
    )
    redhat_advisory = ComponentAdvisory(
        advisory_id="RHSA-example",
        queried_version="1.2.3-4.el9",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="Red Hat:rhel_9::baseos",
                name="openssl",
                purl="pkg:rpm/redhat/openssl?arch=source",
                versions=["0:1.2.3-4.el9"],
            )
        ],
    )
    assert evaluate_osv_advisory(redhat_advisory, unscoped_redhat)[0] == "unknown"

    scoped_redhat = unscoped_redhat.model_copy(update={
        "ecosystem": "Red Hat:enterprise_linux:9::baseos",
        "purl": (
            "pkg:rpm/redhat/openssl@1.2.3-4.el9"
            "?arch=x86_64&epoch=0&distro=rhel-9"
        ),
    })
    redhat_advisory.affected_packages[0].ecosystem = (
        "Red Hat:enterprise_linux:9::baseos"
    )
    assert evaluate_osv_advisory(redhat_advisory, scoped_redhat)[0] == "affected"

    wrong_stream = scoped_redhat.model_copy(update={
        "purl": scoped_redhat.purl.replace("distro=rhel-9", "distro=rhel-8"),
    })
    assert evaluate_osv_advisory(redhat_advisory, wrong_stream)[0] == "unknown"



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


@pytest.mark.parametrize(
    ("namespace", "distro", "ecosystem"),
    [
        ("almalinux", "almalinux-9", "AlmaLinux:9"),
        ("azure-linux", "azurelinux-3", "Azure Linux:3"),
        ("mageia", "mageia-9", "Mageia:9"),
        ("openeuler", "openeuler-24.03-lts", "openEuler:24.03"),
        ("rocky-linux", "rocky-9", "Rocky Linux:9"),
    ],
)
def test_rpm_supported_distro_namespaces_bind_to_osv_release(
    namespace: str, distro: str, ecosystem: str
) -> None:
    component = ComponentFingerprint(
        name="openssl",
        version="1.2.3-1",
        purl=(
            f"pkg:rpm/{namespace}/openssl@1.2.3-1"
            f"?arch=x86_64&distro={distro}"
        ),
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="RPM-SA-example",
        queried_version="1.2.3-1",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem=ecosystem,
                name="openssl",
                purl=f"pkg:rpm/{namespace}/openssl?arch=source",
                versions=["1.2.3-1"],
            )
        ],
    )

    assert evaluate_osv_advisory(advisory, component)[0] == "affected"


def test_rpm_release_qualifier_rejects_malformed_or_conflicting_identity() -> None:
    advisory = ComponentAdvisory(
        advisory_id="ALSA-example",
        queried_version="1.2.3-1",
        affected_packages=[
            ComponentAffectedPackage(
                ecosystem="AlmaLinux:9",
                name="openssl",
                purl="pkg:rpm/almalinux/openssl",
                versions=["1.2.3-1"],
            )
        ],
    )
    malformed = ComponentFingerprint(
        name="openssl",
        version="1.2.3-1",
        purl=(
            "pkg:rpm/almalinux/openssl@1.2.3-1"
            "?arch=x86_64&distro=almalinux-9-stream"
        ),
        source_format="cyclonedx",
    )
    conflicting = malformed.model_copy(update={
        "purl": (
            "pkg:rpm/almalinux/openssl@1.2.3-1"
            "?arch=x86_64&distro=almalinux-9"
        ),
        "ecosystem": "AlmaLinux:8",
    })

    assert evaluate_osv_advisory(advisory, malformed)[0] == "unknown"
    assert evaluate_osv_advisory(advisory, conflicting)[0] == "unknown"
