import pytest

from vre.correlation.purl import canonicalize_purl


def test_canonicalize_purl_sorts_qualifiers_and_normalizes_type_and_keys() -> None:
    assert canonicalize_purl(
        "pkg:RPM/redhat/kernel@1?distro=rhel-9&ARCH=x86_64"
    ) == "pkg:rpm/redhat/kernel@1?arch=x86_64&distro=rhel-9"


@pytest.mark.parametrize(
    ("left", "right"),
    [
        (
            "pkg:rpm/redhat/kernel@1?arch=x86_64&distro=rhel-9",
            "pkg:rpm/redhat/kernel@2?arch=x86_64&distro=rhel-9",
        ),
        (
            "pkg:rpm/redhat/kernel@1?arch=x86_64",
            "pkg:rpm/rocky/kernel@1?arch=x86_64",
        ),
        (
            "pkg:rpm/redhat/kernel@1?arch=x86_64",
            "pkg:rpm/redhat/Kernel@1?arch=x86_64",
        ),
        (
            "pkg:rpm/redhat/kernel@1?arch=x86_64",
            "pkg:rpm/redhat/kernel@1?arch=aarch64",
        ),
        (
            "pkg:rpm/redhat/kernel@1#source",
            "pkg:rpm/redhat/kernel@1#binary",
        ),
    ],
)
def test_canonical_purl_keeps_distinct_package_identities_distinct(
    left: str, right: str
) -> None:
    assert canonicalize_purl(left) != canonicalize_purl(right)


def test_canonicalize_purl_preserves_subpath_and_encoded_qualifier_values() -> None:
    assert canonicalize_purl(
        "pkg:rpm/redhat/kernel@1?distro=rhel%209&arch=x86_64#kernel/tools"
    ) == "pkg:rpm/redhat/kernel@1?arch=x86_64&distro=rhel%209#kernel/tools"


def test_canonicalize_purl_does_not_treat_plus_as_space() -> None:
    literal_plus = canonicalize_purl("pkg:rpm/redhat/kernel@1?arch=x+y")
    encoded_space = canonicalize_purl("pkg:rpm/redhat/kernel@1?arch=x%20y")

    assert literal_plus == "pkg:rpm/redhat/kernel@1?arch=x%2By"
    assert encoded_space == "pkg:rpm/redhat/kernel@1?arch=x%20y"
    assert literal_plus != encoded_space


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "https://example.test/pkg:rpm/kernel",
        "pkg:rpm",
        "pkg:rpm/redhat/kernel@1?arch=x86_64&ARCH=aarch64",
        "pkg:rpm/redhat/kernel@1?arch",
        "pkg:rpm/redhat/kernel@1?arch=x%2",
        "pkg:rpm/redhat/kernel@1?arch=%FF",
        "pkg:rpm/redhat/kernel@1?arch=x86_64&" + "&".join(
            f"q{index}=v" for index in range(64)
        ),
    ],
)
def test_canonicalize_purl_rejects_invalid_or_ambiguous_values(value: str | None) -> None:
    assert canonicalize_purl(value) is None
