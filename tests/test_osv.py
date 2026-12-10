from __future__ import annotations

import json

import httpx
import pytest

from vre.core.exceptions import SourceUnavailableError
from vre.sources.osv import OSVClient


def test_osv_client_queries_versioned_purl_and_normalizes_advisory() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-abcd-1234-efgh",
                        "aliases": ["CVE-2025-12345"],
                        "summary": "Example advisory",
                        "details": "Longer explanation",
                        "published": "2025-01-01T00:00:00Z",
                        "modified": "2025-02-01T00:00:00Z",
                        "references": [{"type": "WEB", "url": "https://example.test/advisory"}],
                        "affected": [
                            {
                                "package": {"name": "example", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [
                                            {"introduced": "0"},
                                            {"fixed": "2.0.0"},
                                        ],
                                    }
                                ],
                                "versions": ["1.2.3", "1.2.4"],
                            }
                        ],
                    }
                ]
            },
        )

    with OSVClient(transport=httpx.MockTransport(handler)) as client:
        advisories = client.fetch_by_purl("pkg:pypi/example@1.2.3")

    assert len(requests) == 1
    assert requests[0].method == "POST"
    assert requests[0].url == "https://api.osv.dev/v1/query"
    assert json.loads(requests[0].content) == {
        "package": {"purl": "pkg:pypi/example@1.2.3"}
    }
    assert len(advisories) == 1
    assert advisories[0].advisory_id == "GHSA-abcd-1234-efgh"
    assert advisories[0].aliases == ["CVE-2025-12345"]
    assert advisories[0].queried_version == "1.2.3"
    assert advisories[0].queried_purl == "pkg:pypi/example@1.2.3"
    assert advisories[0].affected_packages[0].ecosystem == "PyPI"
    assert advisories[0].affected_packages[0].name == "example"
    assert advisories[0].affected_packages[0].versions == ["1.2.3", "1.2.4"]
    assert advisories[0].affected_packages[0].ranges == [{
        "type": "ECOSYSTEM",
        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
    }]
    assert advisories[0].references[0] == (
        "https://osv.dev/vulnerability/GHSA-abcd-1234-efgh"
    )
    assert "fixed=2.0.0" in advisories[0].affected_ranges[0]
    assert advisories[0].affected_versions == ["1.2.3", "1.2.4"]


def test_osv_client_uses_component_version_for_versionless_purl() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"vulns": []})

    with OSVClient(transport=httpx.MockTransport(handler)) as client:
        assert client.fetch_by_purl("pkg:npm/example", "4.5.6") == []

    assert json.loads(requests[0].content) == {
        "package": {"purl": "pkg:npm/example"},
        "version": "4.5.6",
    }


def test_osv_client_rejects_duplicate_or_missing_version() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={}))
    with OSVClient(transport=transport) as client:
        with pytest.raises(ValueError, match="separate version"):
            client.fetch_by_purl("pkg:pypi/example@1.2.3", "1.2.3")
        with pytest.raises(ValueError, match="exact component version"):
            client.fetch_by_purl("pkg:pypi/example")


def test_osv_client_rejects_malformed_vulnerability_collection() -> None:
    with OSVClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"vulns": {}}))
    ) as client:
        with pytest.raises(SourceUnavailableError, match="invalid vulnerabilities list"):
            client.fetch_by_purl("pkg:pypi/example@1.2.3")



def test_osv_parser_tolerates_malformed_optional_advisory_fields() -> None:
    from vre.sources.osv import _to_advisory

    advisory = _to_advisory(
        {
            "id": "OSV-2025-123",
            "references": None,
            "aliases": ["CVE-2025-12345"],
            "affected": [
                {"ranges": None},
                {"ranges": [{"type": "ECOSYSTEM", "events": None}]},
            ],
            "published": "2025-01-01T00:00:00Z",
        },
        "1.2.3",
    )

    assert advisory is not None
    assert advisory.references == ["https://osv.dev/vulnerability/OSV-2025-123"]
    assert advisory.affected_ranges == []
    assert advisory.affected_packages == []
    assert advisory.aliases == ["CVE-2025-12345"]




def test_osv_client_includes_rpm_source_purl_epoch_in_exact_query_version() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "vulns": [{
                    "id": "RHSA-example",
                    "affected": [{
                        "package": {
                            "name": "openssl",
                            "ecosystem": "Rocky Linux:9",
                            "purl": "pkg:rpm/rocky-linux/openssl",
                        },
                        "ranges": [{
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "2:3.0.0-1"}, {"fixed": "2:3.1.0-1"}],
                        }],
                    }],
                }]
            },
        )

    source_purl = (
        "pkg:rpm/rocky-linux/openssl@3.0.7-18.el9"
        "?arch=src&epoch=2&distro=rocky-9"
    )
    with OSVClient(transport=httpx.MockTransport(handler)) as client:
        advisories = client.fetch_by_purl(source_purl, ecosystem="Rocky Linux:9")

    assert json.loads(requests[0].content) == {
        "package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
        "version": "2:3.0.7-18.el9",
    }
    assert advisories[0].queried_purl == source_purl
    assert advisories[0].queried_version == "2:3.0.7-18.el9"



def test_osv_client_queries_debian_package_by_ecosystem_and_distro_release() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"vulns": []})

    purl = "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"
    with OSVClient(transport=httpx.MockTransport(handler)) as client:
        assert client.fetch_by_purl(purl) == []

    assert json.loads(requests[0].content) == {
        "package": {"name": "openssl", "ecosystem": "Debian"},
        "version": "3.0.11-1~deb12u2",
    }


def test_osv_client_rejects_unrecognized_distro_release_for_deb_purl() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"vulns": []}))
    with OSVClient(transport=transport) as client:
        with pytest.raises(ValueError, match="recognized distro qualifier"):
            client.fetch_by_purl("pkg:deb/debian/openssl@3.0.11-1")



def test_osv_client_uses_ubuntu_ecosystem_for_ubuntu_distro_purl() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"vulns": []})

    with OSVClient(transport=httpx.MockTransport(handler)) as client:
        assert client.fetch_by_purl(
            "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=ubuntu-22.04"
        ) == []

    assert json.loads(requests[0].content) == {
        "package": {"name": "openssl", "ecosystem": "Ubuntu"},
        "version": "3.0.2-0ubuntu1",
    }



@pytest.mark.parametrize(
    ("purl", "ecosystem", "expected_ecosystem"),
    [
        (
            "pkg:rpm/rocky-linux/openssl@1.2.3-4.el9?arch=x86_64&distro=rocky-9",
            "Rocky Linux:9",
            "Rocky Linux:9",
        ),
        (
            "pkg:apk/alpine/openssl@3.1.4-r5?arch=x86_64&distro=alpine-3.20",
            None,
            "Alpine:v3.20",
        ),
    ],
)
def test_osv_client_queries_supported_distro_packages_by_ecosystem(
    purl: str, ecosystem: str | None, expected_ecosystem: str
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"vulns": []})

    with OSVClient(transport=httpx.MockTransport(handler)) as client:
        assert client.fetch_by_purl(purl, ecosystem=ecosystem) == []

    package_name = "openssl"
    version = purl.split("@", 1)[1].split("?", 1)[0]
    assert json.loads(requests[0].content) == {
        "package": {"name": package_name, "ecosystem": expected_ecosystem},
        "version": version,
    }


def test_osv_client_rejects_rpm_release_or_product_stream_conflicts() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"vulns": []}))
    with OSVClient(transport=transport) as client:
        with pytest.raises(ValueError, match="release/product ecosystem metadata"):
            client.fetch_by_purl(
                "pkg:rpm/rocky-linux/openssl@1.2.3-4.el9?distro=rocky-9",
                ecosystem="Rocky Linux:8",
            )
        with pytest.raises(ValueError, match="release/product ecosystem metadata"):
            client.fetch_by_purl(
                "pkg:rpm/redhat/openssl@1.2.3-4.el9?distro=rhel-9"
            )
