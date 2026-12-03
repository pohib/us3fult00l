"""Conservative product-name normalization for scanner fingerprints."""

from __future__ import annotations

import re
from dataclasses import dataclass

_TOKEN_RE = re.compile(r"[^a-z0-9]+")


def _key(value: str) -> str:
    return " ".join(_TOKEN_RE.sub(" ", value.casefold()).split())


@dataclass(frozen=True, slots=True)
class ProductIdentity:
    """Normalized product identity while preserving unknown names conservatively."""

    product: str
    vendor: str | None
    key: str
    alias_matched: bool


# This registry intentionally contains only unambiguous product-name aliases.
# Generic service labels such as "ssh", "http", and "database" are not aliases.
_ALIASES: dict[str, tuple[str, str | None]] = {
    "openssh": ("OpenSSH", "OpenBSD"),
    "open ssh": ("OpenSSH", "OpenBSD"),
    "openssh server": ("OpenSSH", "OpenBSD"),
    "open ssh server": ("OpenSSH", "OpenBSD"),
    "apache httpd": ("Apache HTTP Server", "Apache"),
    "apache http server": ("Apache HTTP Server", "Apache"),
    "apache http server project": ("Apache HTTP Server", "Apache"),
    "httpd apache": ("Apache HTTP Server", "Apache"),
    "nginx": ("nginx", "nginx"),
    "nginx http server": ("nginx", "nginx"),
    "nginx web server": ("nginx", "nginx"),
    "microsoft iis": ("Internet Information Services", "Microsoft"),
    "internet information services": ("Internet Information Services", "Microsoft"),
    "iis": ("Internet Information Services", "Microsoft"),
    "postgresql": ("PostgreSQL", "PostgreSQL"),
    "postgres": ("PostgreSQL", "PostgreSQL"),
    "postgresql server": ("PostgreSQL", "PostgreSQL"),
    "postgres server": ("PostgreSQL", "PostgreSQL"),
    "mysql": ("MySQL", "Oracle"),
    "mysql server": ("MySQL", "Oracle"),
    "mariadb": ("MariaDB", "MariaDB"),
    "mariadb server": ("MariaDB", "MariaDB"),
    "redis": ("Redis", "Redis"),
    "redis server": ("Redis", "Redis"),
    "openssl": ("OpenSSL", "OpenSSL"),
    "openssl library": ("OpenSSL", "OpenSSL"),
    "dropbear ssh": ("Dropbear SSH", "Dropbear"),
    "dropbear ssh server": ("Dropbear SSH", "Dropbear"),
    "dropbear": ("Dropbear SSH", "Dropbear"),
}


def normalize_product_identity(
    product: str | None,
    vendor: str | None = None,
) -> ProductIdentity | None:
    """Normalize known aliases; do not infer a product from a generic service label."""
    if not isinstance(product, str) or not product.strip():
        return None

    raw_product = " ".join(product.split())
    alias = _ALIASES.get(_key(raw_product))
    if alias is None:
        canonical_product = raw_product
        canonical_vendor = " ".join(vendor.split()) if vendor and vendor.strip() else None
        alias_matched = False
    else:
        canonical_product, alias_vendor = alias
        explicit_vendor = " ".join(vendor.split()) if vendor and vendor.strip() else None
        canonical_vendor = explicit_vendor or alias_vendor
        alias_matched = True

    vendor_key = _key(canonical_vendor) if canonical_vendor else ""
    product_key = _key(canonical_product)
    return ProductIdentity(
        product=canonical_product,
        vendor=canonical_vendor,
        key=f"{vendor_key}|{product_key}",
        alias_matched=alias_matched,
    )
