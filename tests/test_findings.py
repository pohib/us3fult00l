from __future__ import annotations

from vre.core.findings import stable_finding_id
from vre.core.models import Finding


def test_stable_finding_identity_prefers_template_and_target_evidence() -> None:
    first = Finding(
        source="nuclei_json",
        finding_id="run-specific-001",
        template_id="exposed-admin",
        title="Exposed admin panel",
        host="192.0.2.10",
        port=443,
        matched_at="https://192.0.2.10/admin",
    )
    repeated = first.model_copy(update={"finding_id": "run-specific-999"})

    assert stable_finding_id(first) == stable_finding_id(repeated)


def test_stable_finding_identity_does_not_merge_different_sources_or_paths() -> None:
    first = Finding(
        source="nuclei_json",
        template_id="exposed-admin",
        title="Exposed admin panel",
        host="192.0.2.10",
        port=443,
        matched_at="https://192.0.2.10/Admin",
    )
    different_source = first.model_copy(update={"source": "burp_xml"})
    different_path = first.model_copy(
        update={"matched_at": "https://192.0.2.10/admin"}
    )

    assert stable_finding_id(first) != stable_finding_id(different_source)
    assert stable_finding_id(first) != stable_finding_id(different_path)


def test_stable_finding_identity_merges_same_cve_and_endpoint_across_scanners() -> None:
    nuclei = Finding(
        source="nuclei_json",
        finding_id="template-run-1",
        title="CVE finding from Nuclei",
        host="192.0.2.20",
        port=443,
        cve_ids=["cve-2025-12345"],
        matched_at="https://192.0.2.20/path-a",
    )
    burp = nuclei.model_copy(update={
        "source": "burp_xml",
        "finding_id": "issue-999",
        "title": "CVE finding from Burp",
        "matched_at": "https://192.0.2.20/path-b",
    })

    assert stable_finding_id(nuclei) == stable_finding_id(burp)


def test_stable_finding_identity_keeps_cve_records_separate_by_target_and_port() -> None:
    first = Finding(
        source="nuclei_json",
        title="CVE finding",
        host="192.0.2.20",
        port=443,
        cve_ids=["CVE-2025-12345"],
    )
    other_host = first.model_copy(update={"host": "192.0.2.21"})
    other_port = first.model_copy(update={"port": 8443})

    assert stable_finding_id(first) != stable_finding_id(other_host)
    assert stable_finding_id(first) != stable_finding_id(other_port)


def test_cve_finding_without_target_keeps_scanner_identity() -> None:
    first = Finding(
        source="nuclei_json",
        finding_id="1",
        title="CVE finding",
        cve_ids=["CVE-2025-12345"],
    )
    other = first.model_copy(update={"source": "burp_xml", "finding_id": "2"})
    assert stable_finding_id(first) != stable_finding_id(other)
