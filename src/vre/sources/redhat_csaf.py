"""Red Hat per-CVE CSAF VEX retrieval and conservative product correlation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from vre.cache import get_cached_payload, set_cached_payload
from vre.config import settings
from vre.core.exceptions import SourceNotFoundError, SourceUnavailableError
from vre.sources.http import request_json

RED_HAT_VEX_FEED = "https://security.access.redhat.com/data/csaf/v2/vex-feed"
_CVE_RE = re.compile(r"^CVE-(?P<year>\d{4})-(?P<number>\d{4,})$", re.IGNORECASE)
_MAX_DOCUMENT_BYTES = 5 * 1024 * 1024
_MAX_PRODUCTS = 10_000
_MAX_RELATIONSHIPS = 10_000
_MAX_STATUSES = 5_000
_STATUS_NAMES = ("fixed", "known_affected", "known_not_affected", "under_investigation")


@dataclass(frozen=True, slots=True)
class RedHatProduct:
    product_id: str
    name: str
    purl: str | None
    cpe: str | None
    branch_path: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RedHatVexStatus:
    status: str
    product_id: str
    component_product_id: str | None
    product_cpe: str | None
    component_purl: str | None
    vendor_fix_urls: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RedHatVexDocument:
    cve_id: str
    document_version: str
    document_status: str
    canonical_sha256: str
    source_url: str
    products: tuple[RedHatProduct, ...]
    statuses: tuple[RedHatVexStatus, ...]


def _bounded_text(value: Any, *, limit: int = 2048) -> str | None:
    if isinstance(value, str) and value.strip() and len(value) <= limit:
        return value.strip()
    return None


def _safe_reference(value: Any) -> str | None:
    candidate = _bounded_text(value)
    if candidate is None:
        return None
    parsed = urlparse(candidate)
    if parsed.scheme != "https" or not parsed.netloc:
        return None
    return candidate


def _walk_product_branches(
    branches: Any,
) -> dict[str, RedHatProduct]:
    if not isinstance(branches, list):
        raise SourceUnavailableError("Red Hat CSAF product_tree.branches is invalid.")
    products: dict[str, RedHatProduct] = {}
    visited = 0

    def walk(items: list[Any], parents: tuple[str, ...], depth: int) -> None:
        nonlocal visited
        if depth > 16:
            raise SourceUnavailableError("Red Hat CSAF product tree exceeds maximum depth.")
        for branch in items:
            visited += 1
            if visited > _MAX_PRODUCTS:
                raise SourceUnavailableError("Red Hat CSAF product tree exceeds its size limit.")
            if not isinstance(branch, dict):
                raise SourceUnavailableError(
                    "Red Hat CSAF product tree contains an invalid branch."
                )
            category = _bounded_text(branch.get("category"), limit=64)
            name = _bounded_text(branch.get("name"), limit=1024)
            if category is None or name is None:
                raise SourceUnavailableError("Red Hat CSAF product branch lacks category or name.")
            path = parents + (f"{category}:{name}",)
            product = branch.get("product")
            if product is not None:
                if not isinstance(product, dict):
                    raise SourceUnavailableError("Red Hat CSAF product entry is invalid.")
                product_id = _bounded_text(product.get("product_id"), limit=1024)
                product_name = _bounded_text(product.get("name"), limit=1024) or name
                if product_id is None:
                    raise SourceUnavailableError("Red Hat CSAF product lacks product_id.")
                helper = product.get("product_identification_helper")
                if helper is not None and not isinstance(helper, dict):
                    raise SourceUnavailableError("Red Hat CSAF product helper is invalid.")
                helper = helper if isinstance(helper, dict) else {}
                purl = _bounded_text(helper.get("purl"))
                cpe = _bounded_text(helper.get("cpe"))
                if purl is not None and not purl.startswith("pkg:"):
                    raise SourceUnavailableError("Red Hat CSAF product contains an invalid PURL.")
                if cpe is not None and not cpe.startswith(("cpe:/", "cpe:2.3:")):
                    raise SourceUnavailableError("Red Hat CSAF product contains an invalid CPE.")
                entry = RedHatProduct(product_id, product_name, purl, cpe, path)
                previous = products.get(product_id)
                if previous is not None and previous != entry:
                    raise SourceUnavailableError(
                        "Red Hat CSAF product_id is defined inconsistently."
                    )
                products[product_id] = entry
            children = branch.get("branches", [])
            if children is None:
                children = []
            if not isinstance(children, list):
                raise SourceUnavailableError("Red Hat CSAF child branches are invalid.")
            if children:
                walk(children, path, depth + 1)

    walk(branches, (), 0)
    return products


def parse_redhat_vex(
    payload: dict[str, Any],
    cve_id: str,
    *,
    source_url: str,
) -> RedHatVexDocument:
    """Validate a Red Hat CSAF VEX document and preserve exact product relationships."""
    match = _CVE_RE.fullmatch(cve_id.strip()) if isinstance(cve_id, str) else None
    if match is None:
        raise ValueError("A canonical CVE identifier is required.")
    normalized_cve = f"CVE-{match.group('year')}-{match.group('number')}"

    document = payload.get("document")
    if not isinstance(document, dict):
        raise SourceUnavailableError("Red Hat CSAF document metadata is missing.")
    if document.get("category") != "csaf_vex" or document.get("csaf_version") != "2.0":
        raise SourceUnavailableError("Red Hat response is not a supported CSAF 2.0 VEX document.")
    publisher = document.get("publisher")
    if not isinstance(publisher, dict):
        raise SourceUnavailableError("Red Hat CSAF publisher metadata is missing.")
    if (
        publisher.get("name") != "Red Hat Product Security"
        or publisher.get("namespace") != "https://www.redhat.com"
        or publisher.get("category") != "vendor"
    ):
        raise SourceUnavailableError(
            "CSAF publisher identity does not match Red Hat Product Security."
        )

    tracking = document.get("tracking")
    if not isinstance(tracking, dict):
        raise SourceUnavailableError("Red Hat CSAF tracking metadata is missing.")
    tracking_id = _bounded_text(tracking.get("id"), limit=128)
    version = _bounded_text(tracking.get("version"), limit=32)
    status = _bounded_text(tracking.get("status"), limit=32)
    revision_history = tracking.get("revision_history")
    if (
        tracking_id is None
        or tracking_id.casefold() != normalized_cve.casefold()
        or version is None
        or not version.isdigit()
        or status not in {"final", "interim"}
        or not isinstance(revision_history, list)
        or not revision_history
        or len(revision_history) > 100
    ):
        raise SourceUnavailableError("Red Hat CSAF tracking identity or revision is invalid.")

    product_tree = payload.get("product_tree")
    if not isinstance(product_tree, dict):
        raise SourceUnavailableError("Red Hat CSAF product tree is missing.")
    products = _walk_product_branches(product_tree.get("branches"))

    relationships = product_tree.get("relationships", [])
    if not isinstance(relationships, list) or len(relationships) > _MAX_RELATIONSHIPS:
        raise SourceUnavailableError("Red Hat CSAF product relationships are invalid.")
    component_relationships: dict[str, tuple[str, str]] = {}
    for relationship in relationships:
        if not isinstance(relationship, dict):
            raise SourceUnavailableError("Red Hat CSAF relationship entry is invalid.")
        if relationship.get("category") != "default_component_of":
            continue
        component_ref = _bounded_text(relationship.get("product_reference"), limit=1024)
        parent_ref = _bounded_text(relationship.get("relates_to_product_reference"), limit=1024)
        full_name = relationship.get("full_product_name")
        full_id = (
            _bounded_text(full_name.get("product_id"), limit=1024)
            if isinstance(full_name, dict)
            else None
        )
        if (
            component_ref not in products
            or parent_ref not in products
            or full_id is None
        ):
            raise SourceUnavailableError(
                "Red Hat CSAF component relationship has dangling references."
            )
        relationship_value = (component_ref, parent_ref)
        previous = component_relationships.get(full_id)
        if previous is not None and previous != relationship_value:
            raise SourceUnavailableError(
                "Red Hat CSAF full product ID has conflicting relationships."
            )
        component_relationships[full_id] = relationship_value

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not vulnerabilities or len(vulnerabilities) > 100:
        raise SourceUnavailableError("Red Hat CSAF vulnerabilities list is invalid.")
    matching = [
        item for item in vulnerabilities
        if isinstance(item, dict)
        and isinstance(item.get("cve"), str)
        and item["cve"].casefold() == normalized_cve.casefold()
    ]
    if len(matching) != 1:
        raise SourceUnavailableError(
            "Red Hat CSAF document does not contain exactly the requested CVE."
        )
    vulnerability = matching[0]
    product_status = vulnerability.get("product_status")
    if not isinstance(product_status, dict):
        raise SourceUnavailableError("Red Hat CSAF product_status is missing.")

    remediations: dict[str, list[str]] = {}
    raw_remediations = vulnerability.get("remediations", [])
    if not isinstance(raw_remediations, list):
        raise SourceUnavailableError("Red Hat CSAF remediations are invalid.")
    for remediation in raw_remediations[:5000]:
        if not isinstance(remediation, dict) or remediation.get("category") != "vendor_fix":
            continue
        url = _safe_reference(remediation.get("url"))
        product_ids = remediation.get("product_ids", [])
        if not isinstance(product_ids, list):
            continue
        if url is None:
            continue
        for product_id in product_ids[:_MAX_STATUSES]:
            if isinstance(product_id, str) and product_id.strip():
                remediations.setdefault(product_id, []).append(url)

    statuses: list[RedHatVexStatus] = []
    seen_status_product_ids: set[str] = set()
    for status_name in _STATUS_NAMES:
        product_ids = product_status.get(status_name, [])
        if not isinstance(product_ids, list):
            raise SourceUnavailableError(f"Red Hat CSAF {status_name} status list is invalid.")
        if len(product_ids) > _MAX_STATUSES or len(statuses) + len(product_ids) > _MAX_STATUSES:
            raise SourceUnavailableError("Red Hat CSAF product status exceeds its size limit.")
        for product_id in product_ids:
            if (
                not isinstance(product_id, str)
                or not product_id.strip()
                or product_id not in products and product_id not in component_relationships
            ):
                raise SourceUnavailableError(
                    "Red Hat CSAF status references an unknown product ID."
                )
            if product_id in seen_status_product_ids:
                raise SourceUnavailableError(
                    "Red Hat CSAF product has conflicting or duplicate status entries."
                )
            seen_status_product_ids.add(product_id)
            relation = component_relationships.get(product_id)
            component_id = (
                relation[0]
                if relation
                else product_id if product_id in products else None
            )
            parent_id = relation[1] if relation else None
            component = products.get(component_id) if component_id else None
            parent = products.get(parent_id) if parent_id else None
            statuses.append(
                RedHatVexStatus(
                    status=status_name,
                    product_id=product_id,
                    component_product_id=component_id,
                    product_cpe=parent.cpe if parent else None,
                    component_purl=component.purl if component else None,
                    vendor_fix_urls=tuple(dict.fromkeys(remediations.get(product_id, []))),
                )
            )

    if not statuses:
        raise SourceUnavailableError("Red Hat CSAF document contains no explicit product status.")
    source = _safe_reference(source_url)
    if source is None:
        raise ValueError("A canonical HTTPS source URL is required.")
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode()
    return RedHatVexDocument(
        cve_id=normalized_cve,
        document_version=version,
        document_status=status,
        canonical_sha256=hashlib.sha256(canonical_bytes).hexdigest(),
        source_url=source,
        products=tuple(products.values()),
        statuses=tuple(statuses),
    )


class RedHatVexClient:
    """Fetch Red Hat's binary-RPM-aware per-CVE CSAF VEX documents."""

    def __init__(
        self,
        timeout: float = 20.0,
        user_agent: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            headers={
                "User-Agent": user_agent or settings.http_user_agent,
                "Accept": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    @staticmethod
    def document_url(cve_id: str) -> str:
        match = _CVE_RE.fullmatch(cve_id.strip()) if isinstance(cve_id, str) else None
        if match is None:
            raise ValueError("A canonical CVE identifier is required.")
        return (
            f"{RED_HAT_VEX_FEED}/{match.group('year')}/"
            f"cve-{match.group('year')}-{match.group('number')}.json"
        )

    def fetch_by_cve(self, cve_id: str) -> RedHatVexDocument | None:
        """Return None only when Red Hat confirms that no per-CVE document exists."""
        url = self.document_url(cve_id)
        cache_key = "redhat:csaf:vex:" + cve_id.upper()
        cached = get_cached_payload(cache_key)
        if isinstance(cached, dict):
            return parse_redhat_vex(cached, cve_id, source_url=url)
        try:
            payload = request_json(
                self._client,
                url,
                source="Red Hat CSAF VEX",
                max_response_bytes=_MAX_DOCUMENT_BYTES,
            )
        except SourceNotFoundError:
            return None
        document = parse_redhat_vex(payload, cve_id, source_url=url)
        set_cached_payload(cache_key, payload, 6 * 60 * 60)
        return document

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> RedHatVexClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
