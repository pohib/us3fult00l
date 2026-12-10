import pytest

from vre.core.exceptions import ScanParseError
from vre.input.oci import parse_oci_image_reference


def test_oci_reference_retains_mutable_tag_separately_from_digest() -> None:
    digest = "a" * 64
    parsed = parse_oci_image_reference(
        f"ghcr.io/acme/api:release-4@sha256:{digest}", require_digest=True
    )
    assert parsed.registry == "ghcr.io"
    assert parsed.repository == "acme/api"
    assert parsed.tag == "release-4"
    assert parsed.digest == f"sha256:{digest}"
    assert parsed.immutable is True
    assert parsed.canonical_digest_reference == f"ghcr.io/acme/api@sha256:{digest}"


def test_oci_reference_without_digest_is_not_immutable() -> None:
    parsed = parse_oci_image_reference("docker.io/library/nginx:latest")
    assert parsed.registry == "docker.io"
    assert parsed.repository == "library/nginx"
    assert parsed.tag == "latest"
    assert parsed.digest is None
    assert parsed.immutable is False
    assert parsed.canonical_digest_reference is None
    with pytest.raises(ScanParseError, match="explicit sha256 digest"):
        parse_oci_image_reference("docker.io/library/nginx:latest", require_digest=True)


@pytest.mark.parametrize(
    "value",
    [
        "ghcr.io/acme/api@sha256:abc",
        "ghcr.io/acme/api@sha512:" + "a" * 128,
        "ghcr.io/Acme/api@sha256:" + "a" * 64,
        "ghcr.io/acme/api:bad tag@sha256:" + "a" * 64,
        "ghcr.io:99999/acme/api@sha256:" + "a" * 64,
        "ghcr.io/acme//api@sha256:" + "a" * 64,
    ],
)
def test_oci_reference_rejects_malformed_or_ambiguous_values(value: str) -> None:
    with pytest.raises(ScanParseError):
        parse_oci_image_reference(value)


def test_oci_digest_is_normalized_without_changing_repository_identity() -> None:
    reference = "registry.example:5000/team/service@sha256:" + "A" * 64
    parsed = parse_oci_image_reference(reference, require_digest=True)
    assert parsed.registry == "registry.example:5000"
    assert parsed.digest == "sha256:" + "a" * 64
