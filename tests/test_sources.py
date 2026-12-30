import httpx

from vre.sources.cisa_kev import CISA_KEV_URL, CISAKEVClient
from vre.sources.nvd import NVDClient


def test_nvd_fetch_by_cve_id_parses_cvss_and_description() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "services.nvd.nist.gov"
        assert request.url.params["cveIds"] == "CVE-2024-12345"
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-12345",
                            "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                            "published": "2024-01-01T00:00:00.000",
                            "lastModified": "2024-01-02T00:00:00.000",
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": (
                                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                                            ),
                                            "baseScore": 8.8,
                                            "baseSeverity": "HIGH",
                                        }
                                    }
                                ]
                            },
                        }
                    }
                ]
            },
        )

    with NVDClient(transport=httpx.MockTransport(handler)) as client:
        results = client.fetch_by_ids(["cve-2024-12345"])
    assert len(results) == 1
    assert results[0].cve_id == "CVE-2024-12345"
    assert results[0].cvss_score == 8.8
    assert results[0].cvss_version == "3.1"
    assert results[0].cvss_vector == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert results[0].severity == "high"
    assert results[0].affected == "unknown"
    assert results[0].evidence[0].source == "NVD"


def test_cisa_kev_catalog_lookup() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == CISA_KEV_URL
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2023-99999",
                        "vendorProject": "Example",
                        "product": "Example Product",
                        "notes": "Known exploited test record",
                    }
                ]
            },
        )

    with CISAKEVClient(transport=httpx.MockTransport(handler)) as client:
        catalog = client.get_catalog()
    assert catalog["CVE-2023-99999"]["vendorProject"] == "Example"


def test_nvd_empty_ids_do_not_make_request() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected request to {request.url}")

    with NVDClient(transport=httpx.MockTransport(handler)) as client:
        assert client.fetch_by_ids([]) == []

def test_nvd_fetch_by_cpe_queries_applicability() -> None:
    target_cpe = "cpe:2.3:a:vretest:criterion-fixture:1.5:*:*:*:*:*:*:*"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["cpeName"] == target_cpe
        assert request.url.params["isVulnerable"] == "true"
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-11111",
                            "descriptions": [],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "operator": "OR",
                                            "cpeMatch": [
                                                {
                                                    "criteria": (
                                                        "cpe:2.3:a:vretest:criterion-fixture:"
                                                        "*:*:*:*:*:*:*:*"
                                                    ),
                                                    "versionStartIncluding": "1.0",
                                                    "versionEndExcluding": "2.0",
                                                    "vulnerable": True,
                                                }
                                            ],
                                        }
                                    ]
                                }
                            ],
                        }
                    }
                ]
            },
        )

    with NVDClient(transport=httpx.MockTransport(handler)) as client:
        results = client.fetch_by_cpe(target_cpe)

    assert [item.cve_id for item in results] == ["CVE-2024-11111"]
    assert results[0].affected == "unknown"
    assert any(item.source == "NVD CPE configuration evaluation" for item in results[0].evidence)


def test_nvd_keyword_search_returns_research_candidates() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["keywordSearch"] == "OpenSSH 9.3p1"
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {"cve": {"id": "CVE-2024-12345", "descriptions": []}}
                ]
            },
        )

    with NVDClient(transport=httpx.MockTransport(handler)) as client:
        results = client.fetch_by_keyword("OpenSSH 9.3p1")
    assert [item.cve_id for item in results] == ["CVE-2024-12345"]
    assert results[0].affected == "unknown"


def test_nvd_candidate_preserves_structured_cpe_configuration_for_later_assessment() -> None:
    configurations = [{
        "nodes": [{
            "operator": "OR",
            "cpeMatch": [{
                "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "1.0",
                "versionEndExcluding": "2.0",
                "vulnerable": True,
            }],
        }],
    }]
    candidate = NVDClient._to_candidate({
        "id": "CVE-2026-12345",
        "descriptions": [],
        "configurations": configurations,
    })
    assert candidate is not None
    assert candidate.nvd_configurations == configurations
    assert candidate.affected == "unknown"


def test_nvd_exploit_tag_becomes_unvalidated_poc_reference() -> None:
    candidate = NVDClient._to_candidate(
        {
            "id": "CVE-2024-12345",
            "descriptions": [],
            "references": [
                {"url": "https://example.test/poc", "tags": ["Exploit"]}
            ],
        }
    )
    assert candidate is not None
    assert candidate.public_poc is True
    assert candidate.poc_validated is False
    assert candidate.poc_references[0].url == "https://example.test/poc"



def test_nvd_prefers_cvss_4_and_preserves_its_vector() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-12345",
                            "descriptions": [{"lang": "en", "value": "CVSS selection test"}],
                            "metrics": {
                                "cvssMetricV40": [
                                    {
                                        "cvssData": {
                                            "version": "4.0",
                                            "vectorString": (
                                                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
                                            ),
                                            "baseScore": 9.3,
                                            "baseSeverity": "CRITICAL",
                                        }
                                    }
                                ],
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": (
                                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                                            ),
                                            "baseScore": 8.8,
                                            "baseSeverity": "HIGH",
                                        }
                                    }
                                ],
                            },
                        }
                    }
                ]
            },
        )

    with NVDClient(transport=httpx.MockTransport(handler)) as client:
        results = client.fetch_by_ids(["CVE-2025-12345"])

    assert len(results) == 1
    assert results[0].cvss_score == 9.3
    assert results[0].cvss_version == "4.0"
    assert results[0].cvss_vector == (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    )
