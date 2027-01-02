import pytest

from vre.correlation.identity import normalize_cpe_identity, normalize_product_identity


def test_normalize_curated_openssh_aliases() -> None:
    canonical = normalize_product_identity("OpenSSH")
    alias = normalize_product_identity("Open SSH server")

    assert canonical is not None
    assert alias is not None
    assert canonical.product == "OpenSSH"
    assert alias.product == "OpenSSH"
    assert canonical.key == alias.key
    assert canonical.alias_matched is True
    assert alias.vendor == "OpenBSD"


@pytest.mark.parametrize(
    ("alias", "canonical_product", "canonical_vendor"),
    [
        ("Apache httpd", "Apache HTTP Server", "Apache"),
        ("Apache HTTP Server", "Apache HTTP Server", "Apache"),
        ("nginx web server", "nginx", "nginx"),
        ("IIS", "Internet Information Services", "Microsoft"),
        ("Postgres server", "PostgreSQL", "PostgreSQL"),
        ("MariaDB server", "MariaDB", "MariaDB"),
        ("Redis server", "Redis", "Redis"),
        ("OpenSSL library", "OpenSSL", "OpenSSL"),
        ("Dropbear SSH server", "Dropbear SSH", "Dropbear"),
    ],
)
def test_normalize_curated_product_aliases(
    alias: str,
    canonical_product: str,
    canonical_vendor: str,
) -> None:
    identity = normalize_product_identity(alias)

    assert identity is not None
    assert identity.product == canonical_product
    assert identity.vendor == canonical_vendor
    assert identity.alias_matched is True


def test_normalize_product_keeps_explicit_vendor() -> None:
    identity = normalize_product_identity("OpenSSH", vendor="Example Vendor")

    assert identity is not None
    assert identity.product == "OpenSSH"
    assert identity.vendor == "Example Vendor"


def test_generic_service_labels_are_not_guessed_as_products() -> None:
    identity = normalize_product_identity("ssh")

    assert identity is not None
    assert identity.product == "ssh"
    assert identity.alias_matched is False


def test_empty_product_has_no_identity() -> None:
    assert normalize_product_identity(None) is None
    assert normalize_product_identity("   ") is None


def test_unknown_product_is_preserved_without_alias_guessing() -> None:
    identity = normalize_product_identity("VendorX Product-Z 4")

    assert identity is not None
    assert identity.product == "VendorX Product-Z 4"
    assert identity.alias_matched is False



@pytest.mark.parametrize(
    ("cpe", "canonical_product", "canonical_vendor"),
    [
        (
            "cpe:2.3:a:openbsd:openssh:9.3:*:*:*:*:*:*:*",
            "OpenSSH",
            "OpenBSD",
        ),
        (
            "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
            "Apache HTTP Server",
            "Apache",
        ),
        (
            "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
            "nginx",
            "nginx",
        ),
        (
            "cpe:2.3:a:oracle:mysql:8.0.36:*:*:*:*:*:*:*",
            "MySQL",
            "Oracle",
        ),
    ],
)
def test_normalize_curated_cpe_product_identity(
    cpe: str,
    canonical_product: str,
    canonical_vendor: str,
) -> None:
    identity = normalize_cpe_identity(cpe)

    assert identity is not None
    assert identity.product == canonical_product
    assert identity.vendor == canonical_vendor
    assert identity.alias_matched is True


def test_normalize_cpe_identity_rejects_invalid_or_wildcard_product() -> None:
    assert normalize_cpe_identity("not-a-cpe") is None
    assert normalize_cpe_identity("cpe:2.3:a:vendor:*:*:*:*:*:*:*:*:*") is None


def test_normalize_unknown_cpe_identity_without_guessing() -> None:
    identity = normalize_cpe_identity(
        "cpe:2.3:a:vendor_x:product_y:1.2:*:*:*:*:*:*:*"
    )

    assert identity is not None
    assert identity.product == "product y"
    assert identity.vendor == "vendor x"
    assert identity.alias_matched is False


def test_scanner_alias_and_curated_cpe_resolve_to_the_same_product_identity() -> None:
    scanner = normalize_product_identity("Apache Tomcat")
    cpe = normalize_cpe_identity(
        "cpe:2.3:a:apache:tomcat:10.1:*:*:*:*:*:*:*"
    )
    assert scanner is not None
    assert cpe is not None
    assert scanner.key == cpe.key
