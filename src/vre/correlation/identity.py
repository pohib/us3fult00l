"""Conservative product-name normalization for scanner fingerprints."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vre.correlation.cpe import parse_cpe23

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
    "apache tomcat": ("Apache Tomcat", "Apache"),
    "apache tomcat server": ("Apache Tomcat", "Apache"),
    "tomcat": ("Apache Tomcat", "Apache"),
    "eclipse jetty": ("Eclipse Jetty", "Eclipse"),
    "jetty": ("Eclipse Jetty", "Eclipse"),
    "microsoft sql server": ("Microsoft SQL Server", "Microsoft"),
    "ms sql server": ("Microsoft SQL Server", "Microsoft"),
    "mongodb": ("MongoDB", "MongoDB"),
    "mongodb server": ("MongoDB", "MongoDB"),
    "elasticsearch": ("Elasticsearch", "Elastic"),
    "kibana": ("Kibana", "Elastic"),
    "jenkins": ("Jenkins", "Jenkins Project"),
    "grafana": ("Grafana", "Grafana Labs"),
    "prometheus": ("Prometheus", "Prometheus Authors"),
    "samba": ("Samba", "Samba Team"),
    "isc bind": ("BIND", "Internet Systems Consortium"),
    "bind9": ("BIND", "Internet Systems Consortium"),
    "haproxy": ("HAProxy", "HAProxy Technologies"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "caddy": ("Caddy", "Caddy Server"),
    "traefik": ("Traefik", "Traefik Labs"),
    "postfix": ("Postfix", "Postfix"),
    "dovecot": ("Dovecot", "Dovecot"),
    "exim": ("Exim", "Exim"),
    "openvpn": ("OpenVPN", "OpenVPN"),
    "wireguard": ("WireGuard", "WireGuard"),
    "squid": ("Squid", "Squid"),
    "squid proxy": ("Squid", "Squid"),
    "varnish cache": ("Varnish Cache", "Varnish"),
    "memcached": ("Memcached", "Memcached"),
    "rabbitmq": ("RabbitMQ", "RabbitMQ"),
    "apache activemq": ("Apache ActiveMQ", "Apache"),
    "nodejs": ("Node.js", "OpenJS Foundation"),
    "node js": ("Node.js", "OpenJS Foundation"),
    "django": ("Django", "Django Software Foundation"),
    "wordpress": ("WordPress", "WordPress Foundation"),
    "drupal": ("Drupal", "Drupal"),
}


_CPE_IDENTITIES: dict[tuple[str, str], tuple[str, str]] = {
    ("openbsd", "openssh"): ("OpenSSH", "OpenBSD"),
    ("apache", "http_server"): ("Apache HTTP Server", "Apache"),
    ("nginx", "nginx"): ("nginx", "nginx"),
    ("microsoft", "internet_information_services"): (
        "Internet Information Services",
        "Microsoft",
    ),
    ("postgresql", "postgresql"): ("PostgreSQL", "PostgreSQL"),
    ("oracle", "mysql"): ("MySQL", "Oracle"),
    ("mariadb", "mariadb"): ("MariaDB", "MariaDB"),
    ("redis", "redis"): ("Redis", "Redis"),
    ("openssl", "openssl"): ("OpenSSL", "OpenSSL"),
    ("dropbear", "dropbear_ssh"): ("Dropbear SSH", "Dropbear"),
    ("apache", "tomcat"): ("Apache Tomcat", "Apache"),
    ("eclipse", "jetty"): ("Eclipse Jetty", "Eclipse"),
    ("microsoft", "sql_server"): ("Microsoft SQL Server", "Microsoft"),
    ("mongodb", "mongodb"): ("MongoDB", "MongoDB"),
    ("elastic", "elasticsearch"): ("Elasticsearch", "Elastic"),
    ("elastic", "kibana"): ("Kibana", "Elastic"),
    ("jenkins", "jenkins"): ("Jenkins", "Jenkins Project"),
    ("grafana", "grafana"): ("Grafana", "Grafana Labs"),
    ("prometheus", "prometheus"): ("Prometheus", "Prometheus Authors"),
    ("samba", "samba"): ("Samba", "Samba Team"),
    ("isc", "bind"): ("BIND", "Internet Systems Consortium"),
    ("haproxy", "haproxy"): ("HAProxy", "HAProxy Technologies"),
    ("lighttpd", "lighttpd"): ("lighttpd", "lighttpd"),
    ("caddyserver", "caddy"): ("Caddy", "Caddy Server"),
    ("traefik", "traefik"): ("Traefik", "Traefik Labs"),
    ("openvpn", "openvpn"): ("OpenVPN", "OpenVPN"),
    ("wireguard", "wireguard"): ("WireGuard", "WireGuard"),
    ("squid_cache", "squid"): ("Squid", "Squid"),
    ("varnish_cache", "varnish"): ("Varnish Cache", "Varnish"),
    ("memcached", "memcached"): ("Memcached", "Memcached"),
    ("rabbitmq", "rabbitmq"): ("RabbitMQ", "RabbitMQ"),
    ("apache", "activemq"): ("Apache ActiveMQ", "Apache"),
    ("nodejs", "node_js"): ("Node.js", "OpenJS Foundation"),
}


def normalize_cpe_identity(cpe: str | None) -> ProductIdentity | None:
    """Map a CPE vendor/product pair to a curated scanner product identity."""
    if not isinstance(cpe, str):
        return None
    attributes = parse_cpe23(cpe)
    if attributes is None:
        return None

    vendor, product = attributes[1], attributes[2]
    if vendor in {"*", "-"} or product in {"*", "-"}:
        return None

    vendor_key = _key(vendor.replace("_", " "))
    product_key = _key(product.replace("_", " "))
    curated = _CPE_IDENTITIES.get((vendor_key.replace(" ", "_"), product_key.replace(" ", "_")))
    if curated is not None:
        canonical_product, canonical_vendor = curated
        return normalize_product_identity(canonical_product, vendor=canonical_vendor)

    return normalize_product_identity(
        product.replace("_", " "),
        vendor=vendor.replace("_", " "),
    )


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
