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
