from vre.core.models import ServiceFingerprint, VulnerabilityCandidate
from vre.research import research_services


def test_research_services_queries_cpe_and_keeps_applicability_unknown(monkeypatch) -> None:
    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            assert cpe_name.startswith("cpe:2.3:")
            return [
                VulnerabilityCandidate(
                    cve_id="CVE-2024-22222",
                    description="Test",
                    affected="unknown",
                )
            ]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    services, warnings, sources = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.90",
                port=22,
                service="ssh",
                product="OpenSSH",
                version="9.3p1",
                cpe=["cpe:/a:openbsd:openssh:9.3p1"],
            )
        ]
    )
    assert services[0].candidates[0].cve_id == "CVE-2024-22222"
    assert services[0].candidates[0].affected == "unknown"
    assert warnings == []
    assert sources == ["NVD CPE"]

def test_scanner_cve_is_still_checked_when_nvd_has_no_record(monkeypatch) -> None:
    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_ids(self, identifiers):
            return []

    class FakeKEVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def get_catalog(self):
            return {
                "CVE-2024-33333": {
                    "vendorProject": "Example",
                    "product": "Widget",
                    "dateAdded": "2026-01-01",
                    "requiredAction": "Patch",
                }
            }

    class FakeGitHubClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def find_references(self, cve_id):
            return []

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    class FakeGitHubAdvisoryClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cve(self, cve_id):
            return []

    monkeypatch.setattr("vre.research.CISAKEVClient", FakeKEVClient)
    monkeypatch.setattr("vre.research.GitHubAdvisoryClient", FakeGitHubAdvisoryClient)
    monkeypatch.setattr("vre.research.GitHubPoCClient", FakeGitHubClient)
    from vre.research import research_cves

    candidates, warnings, sources = research_cves(["CVE-2024-33333"])
    assert candidates[0].kev is True
    assert candidates[0].exploitation_status == "known_exploited"
    assert candidates[0].affected == "unknown"
    assert "Example" in candidates[0].evidence[-1].note
    assert "2026-01-01" in candidates[0].evidence[-1].note
    assert any("not found in NVD" in warning for warning in warnings)
    assert "GitHub repository search" in sources


def test_research_services_uses_nvd_keyword_when_cpe_missing(monkeypatch) -> None:
    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_keyword(self, keyword, limit=20):
            assert keyword == "OpenSSH 9.3p1"
            return [
                VulnerabilityCandidate(
                    cve_id="CVE-2024-44444",
                    description="Keyword match",
                    affected="unknown",
                )
            ]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, sources = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.90",
                port=22,
                service="ssh",
                product="OpenSSH",
                version="9.3p1",
                cpe=[],
            )
        ]
    )
    candidate = results[0].candidates[0]
    assert candidate.cve_id == "CVE-2024-44444"
    assert candidate.affected == "unknown"
    assert candidate.confidence == "low"
    assert "NVD keyword search" in sources
    assert warnings == []



def test_research_deduplicates_identical_service_queries(monkeypatch) -> None:
    calls: list[str] = []

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_keyword(self, keyword, limit=20):
            calls.append(keyword)
            return [VulnerabilityCandidate(cve_id="CVE-2024-55555")]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    services, warnings, _ = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.10", port=9012, product="WebSocket++", version="0.8.1"
            ),
            ServiceFingerprint(
                host="192.0.2.10", port=9013, product="WebSocket++", version="0.8.1"
            ),
        ]
    )

    assert calls == ["WebSocket++ 0.8.1"]
    assert all(item.candidates[0].cve_id == "CVE-2024-55555" for item in services)
    assert warnings == []


def test_research_skips_ports_that_are_not_confirmed_open(monkeypatch) -> None:
    def unexpected_client(**kwargs):
        raise AssertionError("NVD must not be queried for filtered or closed ports")

    monkeypatch.setattr("vre.research.NVDClient", unexpected_client)
    services, warnings, sources = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.10", port=22, state="filtered", product="OpenSSH", version="9.3"
            )
        ]
    )

    assert services[0].candidates == []
    assert "not confirmed open" in services[0].notes[0]
    assert warnings == []
    assert sources == []



def test_research_uses_low_confidence_identity_hints(monkeypatch) -> None:
    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_keyword(self, keyword, limit=20):
            assert keyword == "AnyDesk Client"
            return [VulnerabilityCandidate(cve_id="CVE-2024-66666")]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, _ = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.10",
                port=7070,
                service="ssl/realserver?",
                identity_hints=["AnyDesk Client"],
            )
        ]
    )

    assert results[0].candidates[0].cve_id == "CVE-2024-66666"
    assert results[0].candidates[0].confidence == "low"
    assert warnings == []



def test_research_deduplicates_curated_product_aliases(monkeypatch) -> None:
    calls: list[str] = []

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_keyword(self, keyword, limit=20):
            calls.append(keyword)
            return [VulnerabilityCandidate(cve_id="CVE-2024-77777")]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    services, warnings, _ = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.20", port=22, product="OpenSSH", version="9.3"
            ),
            ServiceFingerprint(
                host="192.0.2.21", port=2222, product="Open SSH server", version="9.3"
            ),
        ]
    )

    assert calls == ["OpenSSH 9.3"]
    assert all(item.candidates[0].cve_id == "CVE-2024-77777" for item in services)
    assert warnings == []



def test_research_reports_conflicting_scanner_and_cpe_identities(monkeypatch) -> None:
    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            return []

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    services, warnings, _ = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.55",
                port=443,
                product="OpenSSH",
                version="9.3",
                cpe=["cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"],
            )
        ]
    )

    assert any("Product identity conflict" in note for note in services[0].notes)
    assert any("OpenSSH" in note and "nginx" in note for note in services[0].notes)
    assert warnings == []



def test_research_treats_open_service_state_case_insensitively(monkeypatch) -> None:
    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_keyword(self, keyword, limit=20):
            return [VulnerabilityCandidate(cve_id="CVE-2024-88888")]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, _ = research_services(
        [
            ServiceFingerprint(
                host="192.0.2.99",
                port=443,
                state="OPEN",
                product="nginx",
                version="1.24.0",
            )
        ]
    )

    assert [item.cve_id for item in results[0].candidates] == ["CVE-2024-88888"]
    assert warnings == []



def test_research_marks_deferred_service_queries_explicitly(monkeypatch) -> None:
    from vre.config import settings

    calls: list[str] = []

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_keyword(self, keyword, limit=20):
            calls.append(keyword)
            return []

    monkeypatch.setattr(settings, "nvd_api_key", "")
    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    fingerprints = [
        ServiceFingerprint(
            host=f"192.0.2.{index + 1}",
            port=8000 + index,
            product=f"Example Product {index}",
            version="1.0",
        )
        for index in range(6)
    ]

    results, warnings, sources = research_services(fingerprints)

    assert len(calls) == 5
    assert [item.lookup_status for item in results] == [
        "completed", "completed", "completed", "completed", "completed", "deferred"
    ]
    assert any("lookup budget reached" in item for item in warnings)
    assert "NVD keyword search" in sources



def test_research_components_queries_exact_cpe_and_keeps_applicability_unknown(monkeypatch) -> None:
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components

    calls: list[str] = []

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            calls.append(cpe_name)
            return [
                VulnerabilityCandidate(
                    cve_id="CVE-2025-12345",
                    affected="unknown",
                    confidence="unverified",
                )
            ]

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            return []

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    components = [
        ComponentFingerprint(
            name="openssl",
            version="3.0.2",
            purl="pkg:generic/openssl@3.0.2",
            cpe=["cpe:/a:openssl:openssl:3.0.2"],
            source_format="cyclonedx",
        ),
        ComponentFingerprint(
            name="openssl",
            version="3.0.2",
            purl="pkg:generic/openssl@3.0.2",
            cpe=["cpe:/a:openssl:openssl:3.0.2"],
            source_format="spdx",
        ),
        ComponentFingerprint(
            name="requests",
            version="2.31.0",
            purl="pkg:pypi/requests@2.31.0",
            source_format="cyclonedx",
        ),
    ]

    results, warnings, sources = research_components(components)

    assert len(calls) == 1
    assert calls[0] == "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"
    assert results[0].candidates[0].cve_id == "CVE-2025-12345"
    assert results[1].candidates[0].cve_id == "CVE-2025-12345"
    assert results[0].candidates[0].affected == "unknown"
    assert results[0].lookup_status == "completed"
    assert results[2].lookup_status == "not_attempted"
    assert results[2].osv_lookup_status == "completed"
    assert warnings == []
    assert sources == ["NVD CPE", "OSV"]


def test_research_components_marks_unavailable_cpe_as_unverified(monkeypatch) -> None:
    from vre.core.exceptions import SourceUnavailableError
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components

    class UnavailableNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            raise SourceUnavailableError("NVD is unavailable")

    monkeypatch.setattr("vre.research.NVDClient", UnavailableNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, sources = research_components([
        ComponentFingerprint(
            name="openssl",
            version="3.0.2",
            cpe=["cpe:/a:openssl:openssl:3.0.2"],
            source_format="spdx",
        )
    ])

    assert results[0].lookup_status == "failed"
    assert results[0].candidates == []
    assert warnings == ["NVD is unavailable"]
    assert sources == ["NVD CPE"]



def test_research_components_respects_nvd_query_budget(monkeypatch) -> None:
    from vre.config import settings
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components

    calls: list[str] = []

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            calls.append(cpe_name)
            return []

    monkeypatch.setattr(settings, "nvd_api_key", "")
    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    components = [
        ComponentFingerprint(
            name=f"package-{index}",
            version="1.0",
            cpe=[f"cpe:/a:vendor:package-{index}:1.0"],
            source_format="cyclonedx",
        )
        for index in range(6)
    ]

    results, warnings, _ = research_components(components)

    assert len(calls) == 5
    assert [item.lookup_status for item in results] == [
        "completed", "completed", "completed", "completed", "completed", "deferred"
    ]
    assert any("lookup budget reached" in item for item in warnings)



def test_research_components_uses_osv_for_purl_only_inventory_and_deduplicates(
    monkeypatch,
) -> None:
    from vre.core.models import (
        ComponentAdvisory,
        ComponentAffectedPackage,
        ComponentFingerprint,
    )
    from vre.research import research_components

    calls: list[tuple[str, str | None]] = []

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            calls.append((purl, version))
            return [
                ComponentAdvisory(
                    advisory_id="GHSA-example-1234",
                    aliases=["CVE-2025-12345"],
                    summary="Example issue",
                    queried_version=version or "1.2.3",
                    affected_packages=[
                        ComponentAffectedPackage(
                            ecosystem="PyPI",
                            name="example",
                            versions=["1.2.3"],
                        )
                    ],
                )
            ]

    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    components = [
        ComponentFingerprint(
            name="example",
            version="1.2.3",
            purl="pkg:pypi/example@1.2.3",
            source_format="cyclonedx",
        ),
        ComponentFingerprint(
            name="example",
            version="1.2.3",
            purl="pkg:pypi/example@1.2.3",
            source_format="spdx",
        ),
    ]

    results, warnings, sources = research_components(components)

    assert calls == [("pkg:pypi/example@1.2.3", None)]
    assert results[0].osv_lookup_status == "completed"
    assert results[1].osv_lookup_status == "completed"
    assert results[0].advisories[0].advisory_id == "GHSA-example-1234"
    assert results[1].advisories[0].aliases == ["CVE-2025-12345"]
    assert results[0].advisories[0].component_applicability == "affected"
    assert results[1].advisories[0].component_applicability == "affected"
    assert "explicitly listed" in results[0].advisories[0].component_applicability_reason
    assert results[0].candidates == []
    assert warnings == []
    assert sources == ["OSV"]


def test_research_components_skips_distro_purls_and_requires_exact_versions(
    monkeypatch,
) -> None:
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components

    class UnexpectedOSVClient:
        def __init__(self, **kwargs):
            raise AssertionError("OSV must not query distro PURLs or unversioned packages")

    monkeypatch.setattr("vre.research.OSVClient", UnexpectedOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, sources = research_components(
        [
            ComponentFingerprint(
                name="openssl",
                version="3.0.2",
                purl="pkg:rpm/redhat/openssl@3.0.2?distro=rhel-9",
                source_format="cyclonedx",
            ),
            ComponentFingerprint(
                name="example",
                purl="pkg:pypi/example",
                source_format="cyclonedx",
            ),
            ComponentFingerprint(
                name="example",
                version="2.0.0",
                purl="pkg:pypi/example@1.2.3",
                source_format="cyclonedx",
            ),
        ]
    )

    assert all(item.osv_lookup_status == "not_attempted" for item in results)
    assert any("release/product ecosystem metadata" in note for note in results[0].notes)
    assert any("no exact version" in note for note in results[1].notes)
    assert any("conflicts with the SBOM component version" in note for note in results[2].notes)
    assert warnings == []
    assert sources == []


def test_research_components_records_osv_source_failure(monkeypatch) -> None:
    from vre.core.exceptions import SourceUnavailableError
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components

    class UnavailableOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            raise SourceUnavailableError("OSV unavailable")

    monkeypatch.setattr("vre.research.OSVClient", UnavailableOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, sources = research_components(
        [
            ComponentFingerprint(
                name="example",
                version="1.2.3",
                purl="pkg:pypi/example@1.2.3",
                source_format="spdx",
            )
        ]
    )

    assert results[0].osv_lookup_status == "failed"
    assert results[0].advisories == []
    assert any("OSV unavailable" in warning for warning in warnings)
    assert sources == ["OSV"]



def test_research_components_queries_debian_vendor_advisories(monkeypatch) -> None:
    from vre.core.models import (
        ComponentAdvisory,
        ComponentAffectedPackage,
        ComponentFingerprint,
    )
    from vre.research import research_components

    calls: list[tuple[str, str | None]] = []

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            calls.append((purl, version))
            return [
                ComponentAdvisory(
                    advisory_id="DSA-example",
                    queried_version="1.2.3-1",
                    affected_packages=[
                        ComponentAffectedPackage(
                            ecosystem="Debian",
                            name="openssl",
                            ranges=[{
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "1.0-1"},
                                    {"fixed": "1.2.3-2"},
                                ],
                            }],
                        )
                    ],
                )
            ]

    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    component = ComponentFingerprint(
        name="openssl",
        version="1.2.3-1",
        purl="pkg:deb/debian/openssl@1.2.3-1?distro=debian-12",
        source_format="cyclonedx",
    )
    results, warnings, sources = research_components([component])

    assert calls == [(component.purl, None)]
    assert results[0].osv_lookup_status == "completed"
    assert results[0].advisories[0].component_applicability == "affected"
    assert warnings == []
    assert sources == ["OSV"]


def test_research_components_queries_rpm_advisories_with_release_bound_evr(
    monkeypatch,
) -> None:
    from vre.core.models import (
        ComponentAdvisory,
        ComponentAffectedPackage,
        ComponentFingerprint,
    )
    from vre.research import research_components

    calls: list[tuple[str, str | None, str | None]] = []

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            calls.append((purl, version, ecosystem))
            return [
                ComponentAdvisory(
                    advisory_id="RLSA-example",
                    queried_version="1.2.3-1.el9",
                    affected_packages=[
                        ComponentAffectedPackage(
                            ecosystem="Rocky Linux:9",
                            name="openssl",
                            purl="pkg:rpm/rocky-linux/openssl?arch=source",
                            ranges=[{
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "2:1.2.3-1.el9"},
                                ],
                            }],
                        )
                    ],
                )
            ]

    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    component = ComponentFingerprint(
        name="openssl",
        version="1.2.3-1.el9",
        purl=(
            "pkg:rpm/rocky-linux/openssl@1.2.3-1.el9"
            "?arch=x86_64&epoch=1&distro=rocky-9"
        ),
        source_format="cyclonedx",
    )

    results, warnings, sources = research_components([component])

    assert calls == [(component.purl, None, "Rocky Linux:9")]
    assert results[0].osv_lookup_status == "completed"
    assert results[0].advisories[0].component_applicability == "affected"
    assert warnings == []
    assert sources == ["OSV"]


def test_research_components_queries_explicit_rpm_source_purl_separately(monkeypatch) -> None:
    from vre.core.models import ComponentAdvisory, ComponentAffectedPackage, ComponentFingerprint
    from vre.research import research_components

    binary_purl = (
        "pkg:rpm/rocky-linux/openssl-libs@3.0.7-18.el9"
        "?arch=x86_64&distro=rocky-9"
    )
    source_purl = (
        "pkg:rpm/rocky-linux/openssl@3.0.7-18.el9"
        "?arch=src&epoch=2&distro=rocky-9"
    )
    calls: list[str] = []

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            calls.append(purl)
            package_name = "openssl" if purl == source_purl else "openssl-libs"
            queried_version = "2:3.0.7-18.el9" if purl == source_purl else "3.0.7-18.el9"
            return [
                ComponentAdvisory(
                    advisory_id="RHSA-2026:1234",
                    queried_purl=purl,
                    queried_version=queried_version,
                    affected_packages=[
                        ComponentAffectedPackage(
                            ecosystem="Rocky Linux:9",
                            name=package_name,
                            purl=f"pkg:rpm/rocky-linux/{package_name}",
                            ranges=[{
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": (
                                        "2:3.0.0-1" if purl == source_purl else "0:3.0.0-1"
                                    )},
                                    {"fixed": (
                                        "2:3.0.8-1" if purl == source_purl else "0:3.0.8-1"
                                    )},
                                ],
                            }],
                        )
                    ],
                )
            ]

    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    component = ComponentFingerprint(
        name="openssl-libs",
        version="3.0.7-18.el9",
        purl=binary_purl,
        source_purls=[source_purl],
        source_component_refs=["SPDXRef-openssl-source"],
        source_format="spdx",
    )

    results, warnings, sources = research_components([component])

    assert calls == [binary_purl, source_purl]
    assert len(results[0].advisories) == 2
    binary, source = results[0].advisories
    assert binary.advisory_id == source.advisory_id == "RHSA-2026:1234"
    assert binary.applicability_subject == "component"
    assert binary.component_applicability == "affected"
    assert source.applicability_subject == "source_package"
    assert source.queried_purl == source_purl
    assert source.queried_version == "2:3.0.7-18.el9"
    assert source.source_component_ref == "SPDXRef-openssl-source"
    assert source.component_applicability == "affected"
    assert "Exact package identity matched" in source.component_applicability_reason
    assert warnings == []
    assert sources == ["OSV"]


def test_research_components_rejects_unbound_rpm_source_purl(monkeypatch) -> None:
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components

    binary_purl = (
        "pkg:rpm/rocky-linux/openssl-libs@3.0.7-18.el9"
        "?arch=x86_64&distro=rocky-9"
    )
    invalid_source_purl = (
        "pkg:rpm/redhat/openssl@3.0.7-18.el9"
        "?arch=src&distro=rhel-9"
    )
    calls: list[str] = []

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            calls.append(purl)
            return []

    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    results, warnings, sources = research_components([
        ComponentFingerprint(
            name="openssl-libs",
            version="3.0.7-18.el9",
            purl=binary_purl,
            source_purls=[invalid_source_purl],
            source_component_refs=["SPDXRef-untrusted-source"],
            source_format="spdx",
        )
    ])

    assert calls == [binary_purl]
    assert any("matching RPM vendor namespace" in note for note in results[0].notes)
    assert warnings == []
    assert sources == ["OSV"]



def test_research_components_attaches_redhat_vex_by_package_identity_and_product_stream(
    monkeypatch,
) -> None:
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components
    from vre.sources.redhat_csaf import (
        RedHatProduct,
        RedHatVexDocument,
        RedHatVexStatus,
    )

    cve_id = "CVE-2025-12345"
    purl = "pkg:rpm/redhat/kernel@5.14.0-1.el9?arch=x86_64&distro=rhel-9"
    product_cpe = "cpe:/o:redhat:enterprise_linux:9"

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            return [VulnerabilityCandidate(cve_id=cve_id)]

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            return []

    class FakeRedHatClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cve(self, requested_cve):
            assert requested_cve == cve_id
            return RedHatVexDocument(
                cve_id=cve_id,
                document_version="3",
                document_status="final",
                canonical_sha256="a" * 64,
                source_url=(
                    "https://security.access.redhat.com/data/csaf/v2/vex-feed/"
                    "2025/cve-2025-12345.json"
                ),
                products=(
                    RedHatProduct(
                        product_id="rhel_9",
                        name="Red Hat Enterprise Linux 9",
                        purl=None,
                        cpe=product_cpe,
                        branch_path=("vendor:Red Hat",),
                    ),
                ),
                statuses=(
                    RedHatVexStatus(
                        status="fixed",
                        product_id="rhel_9:kernel-0:5.14.0-1.el9.x86_64",
                        component_product_id="kernel-0:5.14.0-1.el9.x86_64",
                        product_cpe=product_cpe,
                        component_purl=(
                            "pkg:RPM/redhat/kernel@5.14.0-1.el9?"
                            "distro=rhel-9&ARCH=x86_64"
                        ),
                        vendor_fix_urls=("https://access.redhat.com/errata/RHSA-2025:1234",),
                    ),
                ),
            )

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr("vre.research.RedHatVexClient", FakeRedHatClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    component = ComponentFingerprint(
        name="kernel",
        version="5.14.0-1.el9",
        purl=purl,
        cpe=["cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*"],
        source_format="cyclonedx",
    )

    results, warnings, sources = research_components([component])

    assert len(results[0].vendor_vex_evidence) == 1
    evidence = results[0].vendor_vex_evidence[0]
    assert evidence.status == "fixed"
    assert evidence.component_purl == (
        "pkg:RPM/redhat/kernel@5.14.0-1.el9?distro=rhel-9&ARCH=x86_64"
    )
    assert evidence.product_cpe == product_cpe
    assert evidence.vendor_fix_urls == [
        "https://access.redhat.com/errata/RHSA-2025:1234"
    ]
    assert evidence.package_applicability == "not_affected"
    assert "equal to or newer" in evidence.package_applicability_reason
    assert "Red Hat CSAF VEX" in sources
    assert warnings == []


def test_research_components_does_not_attach_redhat_vex_on_cpe_mismatch(
    monkeypatch,
) -> None:
    from vre.core.models import ComponentFingerprint
    from vre.research import research_components
    from vre.sources.redhat_csaf import (
        RedHatProduct,
        RedHatVexDocument,
        RedHatVexStatus,
    )

    cve_id = "CVE-2025-12345"
    queried_purl = "pkg:rpm/redhat/kernel@5.14.0-1.el9?arch=x86_64"

    class FakeNVDClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cpe(self, cpe_name):
            return [VulnerabilityCandidate(cve_id=cve_id)]

    class FakeOSVClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_purl(self, purl, version=None, ecosystem=None):
            return []

    class FakeRedHatClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def fetch_by_cve(self, requested_cve):
            return RedHatVexDocument(
                cve_id=cve_id,
                document_version="3",
                document_status="final",
                canonical_sha256="b" * 64,
                source_url="https://security.access.redhat.com/example.json",
                products=(
                    RedHatProduct(
                        product_id="rhel_8",
                        name="Red Hat Enterprise Linux 8",
                        purl=None,
                        cpe="cpe:/o:redhat:enterprise_linux:8",
                        branch_path=("vendor:Red Hat",),
                    ),
                ),
                statuses=(
                    RedHatVexStatus(
                        status="known_affected",
                        product_id="rhel_8:kernel",
                        component_product_id="kernel",
                        product_cpe="cpe:/o:redhat:enterprise_linux:8",
                        component_purl=queried_purl,
                        vendor_fix_urls=(),
                    ),
                ),
            )

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr("vre.research.RedHatVexClient", FakeRedHatClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    component = ComponentFingerprint(
        name="kernel",
        version="5.14.0-1.el9",
        purl=queried_purl,
        cpe=["cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*"],
        source_format="cyclonedx",
    )

    results, warnings, _ = research_components([component])

    assert results[0].vendor_vex_evidence == []
    assert any(
        "matching Red Hat RPM package identity and product stream" in note
        for note in results[0].notes
    )
    assert warnings == []


def test_github_security_advisory_enrichment_preserves_nvd_authority(monkeypatch) -> None:
    from vre.core.models import VulnerabilityCandidate
    from vre.research import _enrich_candidates

    class EmptyKEV:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def get_catalog(self): return {}

    class AdvisoryClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def fetch_by_cve(self, cve_id):
            assert cve_id == "CVE-2025-12345"
            return [{
                "ghsa_id": "GHSA-ABCD-1234-EFGH",
                "cve_id": cve_id,
                "summary": "GHSA summary",
                "severity": "high",
                "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N"},
                "published_at": "2025-01-01T00:00:00Z",
                "updated_at": "2025-01-02T00:00:00Z",
                "html_url": "https://github.com/advisories/GHSA-ABCD-1234-EFGH",
            }]

    class EmptyPoC:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def find_references(self, cve_id): return []

    class EmptyExploitDB(EmptyPoC):
        pass

    monkeypatch.setattr("vre.research.CISAKEVClient", EmptyKEV)
    monkeypatch.setattr("vre.research.GitHubAdvisoryClient", AdvisoryClient)
    monkeypatch.setattr("vre.research.GitHubPoCClient", EmptyPoC)
    monkeypatch.setattr("vre.research.ExploitDBClient", EmptyExploitDB)
    original = VulnerabilityCandidate(
        cve_id="CVE-2025-12345",
        description="NVD description",
        severity="critical",
        cvss_score=9.8,
        cvss_vector="CVSS:4.0/AV:N",
    )

    enriched, warnings, sources = _enrich_candidates([original])

    assert warnings == []
    assert "GitHub Security Advisories" in sources
    assert enriched[0].aliases == ["GHSA-ABCD-1234-EFGH"]
    assert enriched[0].description == "NVD description"
    assert enriched[0].severity == "critical"
    assert enriched[0].cvss_score == 9.8
    assert enriched[0].cvss_vector == "CVSS:4.0/AV:N"
    assert enriched[0].evidence_confidence_score == 15
    assert enriched[0].evidence_confidence_factors == [
        "Reviewed GitHub Security Advisory (+15)"
    ]
    evidence = [
        item for item in enriched[0].evidence
        if item.source == "GitHub Security Advisories"
    ]
    assert len(evidence) == 1
    assert evidence[0].url.endswith("GHSA-ABCD-1234-EFGH")



def test_invalid_scanner_cve_does_not_abort_advisory_enrichment(monkeypatch) -> None:
    from vre.core.models import VulnerabilityCandidate
    from vre.research import _enrich_candidates

    class EmptyClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def get_catalog(self): return {}
        def find_references(self, identifier): return []

    class InvalidAdvisoryClient(EmptyClient):
        def fetch_by_cve(self, identifier):
            raise ValueError("GitHub Advisory lookup requires a valid CVE identifier.")

    monkeypatch.setattr("vre.research.CISAKEVClient", EmptyClient)
    monkeypatch.setattr("vre.research.GitHubAdvisoryClient", InvalidAdvisoryClient)
    monkeypatch.setattr("vre.research.GitHubPoCClient", EmptyClient)
    monkeypatch.setattr("vre.research.ExploitDBClient", EmptyClient)

    candidates, warnings, _ = _enrich_candidates([
        VulnerabilityCandidate(cve_id="not-a-cve", affected="unknown")
    ])

    assert len(candidates) == 1
    assert candidates[0].cve_id == "not-a-cve"
    assert any("lookup skipped for not-a-cve" in warning for warning in warnings)


def test_research_components_applies_ghsa_ranges_per_exact_component(monkeypatch) -> None:
    from vre.core.models import ComponentFingerprint, VulnerabilityCandidate
    from vre.research import research_components

    calls: list[str] = []

    class FakeNVDClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def fetch_by_cpe(self, cpe):
            return [VulnerabilityCandidate(cve_id="CVE-2025-12345")]

    class FakeOSVClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def fetch_by_purl(self, purl, version=None, ecosystem=None): return []

    class FakeGHSAClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def fetch_by_cve(self, cve_id):
            calls.append(cve_id)
            return [{
                "ghsa_id": "GHSA-ABCD-1234-EFGH",
                "cve_id": cve_id,
                "summary": "Example advisory",
                "description": "Affected package range",
                "severity": "high",
                "cvss": {"score": 8.1},
                "published_at": "2025-01-01T00:00:00Z",
                "updated_at": "2025-01-02T00:00:00Z",
                "html_url": "https://github.com/advisories/GHSA-ABCD-1234-EFGH",
                "vulnerabilities": [{
                    "ecosystem": "npm",
                    "name": "example",
                    "vulnerable_version_range": ">= 1.0.0, < 2.0.0",
                    "first_patched_version": "2.0.0",
                }],
            }]

    monkeypatch.setattr("vre.research.NVDClient", FakeNVDClient)
    monkeypatch.setattr("vre.research.OSVClient", FakeOSVClient)
    monkeypatch.setattr("vre.research.GitHubAdvisoryClient", FakeGHSAClient)
    monkeypatch.setattr(
        "vre.research._enrich_candidates",
        lambda candidates: (candidates, [], []),
    )
    components = [
        ComponentFingerprint(
            name="example", version="1.5.0", purl="pkg:npm/example@1.5.0",
            cpe=["cpe:/a:example:example:1.5.0"], ecosystem="npm",
            source_format="cyclonedx",
        ),
        ComponentFingerprint(
            name="example", version="2.0.0", purl="pkg:npm/example@2.0.0",
            cpe=["cpe:/a:example:example:2.0.0"], ecosystem="npm",
            source_format="cyclonedx",
        ),
    ]

    results, warnings, sources = research_components(components)

    assert calls == ["CVE-2025-12345"]
    assert warnings == []
    assert "GitHub Security Advisories" in sources
    assert [item.ghsa_lookup_status for item in results] == ["completed", "completed"]
    first = next(
        item for item in results[0].advisories
        if item.source == "GitHub Security Advisories"
    )
    second = next(
        item for item in results[1].advisories
        if item.source == "GitHub Security Advisories"
    )
    assert first.component_applicability == "affected"
    assert second.component_applicability == "not_affected"


def test_unauthenticated_github_advisory_budget_is_hard_capped(monkeypatch) -> None:
    from vre.config import settings
    from vre.core.models import VulnerabilityCandidate
    from vre.research import _enrich_candidates

    calls: list[str] = []

    class EmptyKEV:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def get_catalog(self): return {}

    class AdvisoryClient:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def fetch_by_cve(self, cve_id):
            calls.append(cve_id)
            return []

    class EmptyReferences:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def find_references(self, identifier): return []

    monkeypatch.setattr(settings, "github_token", "")
    monkeypatch.setattr(settings, "github_advisory_query_limit", 100)
    monkeypatch.setattr(settings, "github_unauthenticated_cve_query_limit", 100)
    monkeypatch.setattr("vre.research.CISAKEVClient", EmptyKEV)
    monkeypatch.setattr("vre.research.GitHubAdvisoryClient", AdvisoryClient)
    monkeypatch.setattr("vre.research.GitHubPoCClient", EmptyReferences)
    monkeypatch.setattr("vre.research.ExploitDBClient", EmptyReferences)

    candidates, warnings, _ = _enrich_candidates([
        VulnerabilityCandidate(cve_id=f"CVE-2025-{12345 + index}")
        for index in range(6)
    ])

    assert len(candidates) == 6
    assert len(calls) == 5
    assert any("first 5 CVE identifiers" in warning for warning in warnings)
