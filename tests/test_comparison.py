from datetime import UTC, datetime

from vre.comparison import compare_reports
from vre.core.models import (
    Finding,
    HostFingerprint,
    ResearchReport,
    ServiceFingerprint,
    ServiceResearch,
    VulnerabilityCandidate,
)


def _report(*, version: str, findings: list[Finding], cves: list[str]) -> ResearchReport:
    fingerprint = ServiceFingerprint(
        host="192.0.2.10", port=443, protocol="tcp",
        service="https", product="nginx", version=version,
    )
    return ResearchReport(
        parser="nmap",
        generated_at=datetime(2026, 12, 4, tzinfo=UTC),
        services=[
            ServiceResearch(
                fingerprint=fingerprint,
                candidates=[VulnerabilityCandidate(cve_id=cve) for cve in cves],
            )
        ],
        findings=findings,
    )


def test_compare_reports_detects_added_removed_and_changed_items() -> None:
    old = _report(
        version="1.24.0",
        findings=[Finding(source="nuclei", finding_id="old", title="Old issue")],
        cves=["CVE-2024-0001", "CVE-2024-0002"],
    )
    new = _report(
        version="1.26.0",
        findings=[
            Finding(source="nuclei", finding_id="old", title="Old issue", severity="high"),
            Finding(source="nuclei", finding_id="new", title="New issue"),
        ],
        cves=["CVE-2024-0002", "CVE-2024-0003"],
    )

    result = compare_reports(old, new)

    assert result["services"]["changed"][0]["before"]["version"] == "1.24.0"
    assert result["services"]["changed"][0]["after"]["version"] == "1.26.0"
    assert len(result["findings"]["added"]) == 1
    assert len(result["findings"]["changed"]) == 1
    assert result["vulnerabilities"]["added"][0]["cve_id"] == "CVE-2024-0003"
    assert result["vulnerabilities"]["removed"][0]["cve_id"] == "CVE-2024-0001"
    assert result["vulnerabilities"]["unchanged"] == 1


def test_compare_identical_reports_has_no_changes() -> None:
    report = _report(version="1.24.0", findings=[], cves=["CVE-2024-0001"])

    result = compare_reports(report, report)

    assert result["services"]["changed"] == []
    assert result["findings"]["added"] == []
    assert result["vulnerabilities"]["changed"] == []
    assert result["vulnerabilities"]["unchanged"] == 1



def test_compare_reports_detects_host_metadata_changes() -> None:
    old = ResearchReport(
        parser="nmap",
        services=[],
        hosts=[HostFingerprint(address="192.0.2.10", status="up", mac_vendor="Vendor A")],
    )
    new = ResearchReport(
        parser="nmap",
        services=[],
        hosts=[HostFingerprint(address="192.0.2.10", status="up", mac_vendor="Vendor B")],
    )

    result = compare_reports(old, new)

    assert result["hosts"]["changed"][0]["before"]["mac_vendor"] == "Vendor A"
    assert result["hosts"]["changed"][0]["after"]["mac_vendor"] == "Vendor B"



def test_compare_reports_tracks_component_version_changes_by_purl() -> None:
    from vre.core.models import ComponentFingerprint

    before = ResearchReport(
        parser="cyclonedx_json",
        services=[],
        components=[
            ComponentFingerprint(
                name="requests",
                version="2.31.0",
                purl="pkg:pypi/requests@2.31.0",
                source_format="cyclonedx",
            )
        ],
    )
    after = ResearchReport(
        parser="cyclonedx_json",
        services=[],
        components=[
            ComponentFingerprint(
                name="requests",
                version="2.32.0",
                purl="pkg:pypi/requests@2.32.0",
                source_format="cyclonedx",
            )
        ],
    )

    result = compare_reports(before, after)

    assert result["components"]["added"] == []
    assert result["components"]["removed"] == []
    assert len(result["components"]["changed"]) == 1
    assert result["components"]["changed"][0]["before"]["version"] == "2.31.0"
    assert result["components"]["changed"][0]["after"]["version"] == "2.32.0"



def test_compare_reports_tracks_component_research_changes() -> None:
    from vre.core.models import (
        ComponentAdvisory,
        ComponentFingerprint,
        ComponentResearch,
        VulnerabilityCandidate,
    )

    component = ComponentFingerprint(
        name="openssl",
        version="3.0.2",
        purl="pkg:generic/openssl",
        source_format="cyclonedx",
    )
    before = ResearchReport(
        parser="cyclonedx_json",
        services=[],
        component_research=[
            ComponentResearch(
                component=component,
                lookup_status="completed",
                candidates=[],
            )
        ],
    )
    after = ResearchReport(
        parser="cyclonedx_json",
        services=[],
        component_research=[
            ComponentResearch(
                component=component,
                lookup_status="completed",
                candidates=[VulnerabilityCandidate(cve_id="CVE-2025-12345")],
                advisories=[
                    ComponentAdvisory(
                        advisory_id="GHSA-example-1234",
                        aliases=["CVE-2025-12345"],
                        queried_version="3.0.2",
                    )
                ],
                osv_lookup_status="completed",
            )
        ],
    )

    result = compare_reports(before, after)

    assert len(result["component_research"]["changed"]) == 1
    changed = result["component_research"]["changed"][0]["after"]
    assert changed["candidates"][0]["cve_id"] == "CVE-2025-12345"
    assert changed["advisories"][0]["advisory_id"] == "GHSA-example-1234"
    assert changed["osv_lookup_status"] == "completed"
