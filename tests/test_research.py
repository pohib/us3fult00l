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
