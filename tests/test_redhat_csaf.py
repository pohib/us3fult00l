import httpx
import pytest

from vre.core.exceptions import SourceUnavailableError
from vre.sources.redhat_csaf import (
    RED_HAT_VEX_FEED,
    RedHatVexClient,
    parse_redhat_vex,
)


def vex_payload() -> dict:
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "publisher": {
                "category": "vendor",
                "name": "Red Hat Product Security",
                "namespace": "https://www.redhat.com",
            },
            "tracking": {
                "id": "CVE-2025-12345",
                "version": "3",
                "status": "final",
                "revision_history": [
                    {"date": "2025-01-01T00:00:00Z", "number": "1", "summary": "Initial"}
                ],
            },
        },
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": "Red Hat",
                    "branches": [
                        {
                            "category": "product_family",
                            "name": "Red Hat Enterprise Linux",
                            "branches": [
                                {
                                    "category": "product_name",
                                    "name": "Red Hat Enterprise Linux 9",
                                    "product": {
                                        "name": "Red Hat Enterprise Linux 9",
                                        "product_id": "rhel_9",
                                        "product_identification_helper": {
                                            "cpe": "cpe:/o:redhat:enterprise_linux:9"
                                        },
                                    },
                                },
                                {
                                    "category": "architecture",
                                    "name": "src",
                                    "branches": [
                                        {
                                            "category": "product_version",
                                            "name": "kernel-0:5.14.0-1.el9.src",
                                            "product": {
                                                "name": "kernel-0:5.14.0-1.el9.src",
                                                "product_id": "kernel-0:5.14.0-1.el9.src",
                                                "product_identification_helper": {
                                                    "purl": (
                                                        "pkg:rpm/redhat/kernel@5.14.0-1.el9?"
                                                        "arch=src"
                                                    )
                                                },
                                            },
                                        }
                                    ],
                                },
                                {
                                    "category": "architecture",
                                    "name": "x86_64",
                                    "branches": [
                                        {
                                            "category": "product_version",
                                            "name": "kernel-0:5.14.0-1.el9.x86_64",
                                            "product": {
                                                "name": "kernel-0:5.14.0-1.el9.x86_64",
                                                "product_id": "kernel-0:5.14.0-1.el9.x86_64",
                                                "product_identification_helper": {
                                                    "purl": (
                                                        "pkg:rpm/redhat/kernel@5.14.0-1.el9?"
                                                        "arch=x86_64"
                                                    )
                                                },
                                            },
                                        }
                                    ],
                                },
                            ],
                        }
                    ],
                }
            ],
            "relationships": [
                {
                    "category": "default_component_of",
                    "full_product_name": {
                        "name": "kernel as a component of RHEL 9",
                        "product_id": "rhel_9:kernel-0:5.14.0-1.el9.x86_64",
                    },
                    "product_reference": "kernel-0:5.14.0-1.el9.x86_64",
                    "relates_to_product_reference": "rhel_9",
                },
                {
                    "category": "default_component_of",
                    "full_product_name": {
                        "name": "kernel source as a component of RHEL 9",
                        "product_id": "rhel_9:kernel-0:5.14.0-1.el9.src",
                    },
                    "product_reference": "kernel-0:5.14.0-1.el9.src",
                    "relates_to_product_reference": "rhel_9",
                },
            ],
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2025-12345",
                "product_status": {
                    "fixed": ["rhel_9:kernel-0:5.14.0-1.el9.x86_64"],
                    "known_affected": ["rhel_9:kernel-0:5.14.0-1.el9.src"],
                    "known_not_affected": [],
                    "under_investigation": [],
                },
                "remediations": [
                    {
                        "category": "vendor_fix",
                        "details": "Install the vendor update.",
                        "url": "https://access.redhat.com/errata/RHSA-2025:1234",
                        "product_ids": ["rhel_9:kernel-0:5.14.0-1.el9.x86_64"],
                    }
                ],
            }
        ],
    }


def test_parse_redhat_vex_maps_binary_product_through_exact_relationship() -> None:
    result = parse_redhat_vex(
        vex_payload(),
        "cve-2025-12345",
        source_url=f"{RED_HAT_VEX_FEED}/2025/cve-2025-12345.json",
    )

    fixed = next(item for item in result.statuses if item.status == "fixed")
    assert result.cve_id == "CVE-2025-12345"
    assert result.document_version == "3"
    assert len(result.canonical_sha256) == 64
    assert fixed.product_id == "rhel_9:kernel-0:5.14.0-1.el9.x86_64"
    assert fixed.component_product_id == "kernel-0:5.14.0-1.el9.x86_64"
    assert fixed.component_purl == (
        "pkg:rpm/redhat/kernel@5.14.0-1.el9?arch=x86_64"
    )
    assert fixed.product_cpe == "cpe:/o:redhat:enterprise_linux:9"
    assert fixed.vendor_fix_urls == (
        "https://access.redhat.com/errata/RHSA-2025:1234",
    )


def test_parse_redhat_vex_keeps_srpm_and_binary_rpm_statuses_separate() -> None:
    result = parse_redhat_vex(
        vex_payload(),
        "CVE-2025-12345",
        source_url=f"{RED_HAT_VEX_FEED}/2025/cve-2025-12345.json",
    )

    fixed = next(item for item in result.statuses if item.status == "fixed")
    affected = next(item for item in result.statuses if item.status == "known_affected")
    assert fixed.component_product_id != affected.component_product_id
    assert fixed.component_purl.endswith("arch=x86_64")
    assert affected.component_purl.endswith("arch=src")
    assert affected.product_id != fixed.product_id


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda value: value["document"]["publisher"].update(
                {"name": "Untrusted Publisher"}
            ),
            "publisher identity",
        ),
        (
            lambda value: value["document"]["tracking"].update({"id": "CVE-2025-99999"}),
            "tracking identity",
        ),
        (
            lambda value: value["product_tree"]["relationships"][0].update(
                {"product_reference": "missing-component"}
            ),
            "dangling references",
        ),
        (
            lambda value: value["vulnerabilities"][0]["product_status"].update(
                {"fixed": ["unknown-product"]}
            ),
            "unknown product",
        ),
        (
            lambda value: value["vulnerabilities"][0]["product_status"].update(
                {"known_affected": ["rhel_9:kernel-0:5.14.0-1.el9.x86_64"]}
            ),
            "duplicate status",
        ),
    ],
)
def test_parse_redhat_vex_rejects_untrusted_or_ambiguous_documents(mutate, message) -> None:
    payload = vex_payload()
    mutate(payload)
    with pytest.raises(SourceUnavailableError, match=message):
        parse_redhat_vex(
            payload,
            "CVE-2025-12345",
            source_url=f"{RED_HAT_VEX_FEED}/2025/cve-2025-12345.json",
        )


def test_redhat_vex_client_uses_binary_aware_per_cve_feed(monkeypatch) -> None:
    payload = vex_payload()
    monkeypatch.setattr("vre.sources.redhat_csaf.get_cached_payload", lambda _: None)
    monkeypatch.setattr(
        "vre.sources.redhat_csaf.set_cached_payload",
        lambda *args: None,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == (
            f"{RED_HAT_VEX_FEED}/2025/cve-2025-12345.json"
        )
        return httpx.Response(200, json=payload)

    with RedHatVexClient(transport=httpx.MockTransport(handler)) as client:
        result = client.fetch_by_cve("CVE-2025-12345")
    assert result.cve_id == "CVE-2025-12345"


def test_redhat_vex_client_rejects_invalid_cve_before_network() -> None:
    with RedHatVexClient(
        transport=httpx.MockTransport(
            lambda request: (_ for _ in ()).throw(AssertionError(request.url))
        )
    ) as client:
        with pytest.raises(ValueError, match="canonical CVE"):
            client.fetch_by_cve("../CVE-2025-12345")


def test_redhat_vex_client_returns_none_only_for_confirmed_missing_document(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.redhat_csaf.get_cached_payload", lambda _: None)
    with RedHatVexClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(404, json={"error": "not found"})
        )
    ) as client:
        assert client.fetch_by_cve("CVE-2025-12345") is None


def test_redhat_vex_client_does_not_hide_server_errors(monkeypatch) -> None:
    monkeypatch.setattr("vre.sources.redhat_csaf.get_cached_payload", lambda _: None)
    with RedHatVexClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(503, json={"error": "unavailable"})
        )
    ) as client:
        with pytest.raises(SourceUnavailableError, match="Red Hat CSAF VEX"):
            client.fetch_by_cve("CVE-2025-12345")


def test_redhat_vex_client_does_not_cache_unvalidated_payload(monkeypatch) -> None:
    cache_writes: list[tuple[object, ...]] = []
    monkeypatch.setattr("vre.sources.redhat_csaf.get_cached_payload", lambda _: None)
    monkeypatch.setattr(
        "vre.sources.redhat_csaf.set_cached_payload",
        lambda *args: cache_writes.append(args),
    )
    with RedHatVexClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"document": {"category": "invalid"}})
        )
    ) as client:
        with pytest.raises(SourceUnavailableError, match="not a supported CSAF"):
            client.fetch_by_cve("CVE-2025-12345")
    assert cache_writes == []
