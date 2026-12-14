from __future__ import annotations

import pytest

from vre.core.evidence_resolver import resolve_core_evidence_sources


def _record(engagement_id: str = "engagement-1") -> dict[str, object]:
    return {
        "analysis_id": "analysis-1",
        "engagement_id": engagement_id,
        "cluster_id": "cluster-a",
        "analysis_sha256": "a" * 64,
        "previous_source_sha256": "b" * 64,
        "current_source_sha256": "c" * 64,
        "audit_source_sha256": "d" * 64,
        "analyzer_version": "1.0",
        "analysis": {
            "analysis_type": "kubernetes_inventory_rbac_temporal",
            "inventory": {"previous": {}, "current": {}},
            "rbac_analysis": {},
            "audit_analysis": {},
            "workload_changes": {},
            "findings_created": False,
            "attack_graph_edges_created": False,
        },
    }


def test_resolver_derives_only_server_defined_kubernetes_evidence_keys() -> None:
    result = resolve_core_evidence_sources(
        "engagement-1",
        [{
            "source_type": "kubernetes_assessment_analysis",
            "source_id": "analysis-1",
        }],
        load_kubernetes_analysis=lambda engagement_id, analysis_id: _record(),
    )
    assert set(result) == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
        "kubernetes.workload_snapshots",
    }
    assert result["kubernetes.audit_events"]["sources"][0]["source_digests"] == {
        "previous": "b" * 64,
        "current": "c" * 64,
        "audit": "d" * 64,
    }


def test_resolver_rejects_missing_or_foreign_analysis() -> None:
    with pytest.raises(ValueError, match="not found in this engagement"):
        resolve_core_evidence_sources(
            "engagement-1",
            [{
                "source_type": "kubernetes_assessment_analysis",
                "source_id": "analysis-foreign",
            }],
            load_kubernetes_analysis=lambda _engagement_id, _analysis_id: None,
        )


def test_resolver_rejects_invalid_record_digest_and_source_types() -> None:
    record = _record()
    record["analysis_sha256"] = "not-a-digest"
    with pytest.raises(ValueError, match="invalid digest provenance"):
        resolve_core_evidence_sources(
            "engagement-1",
            [{
                "source_type": "kubernetes_assessment_analysis",
                "source_id": "analysis-1",
            }],
            load_kubernetes_analysis=lambda _engagement_id, _analysis_id: record,
        )
    with pytest.raises(ValueError, match="Unsupported Core evidence source type"):
        resolve_core_evidence_sources(
            "engagement-1",
            [{"source_type": "caller_supplied", "source_id": "anything"}],
            load_kubernetes_analysis=lambda _engagement_id, _analysis_id: None,
        )


def _sbom_record(components: list[dict[str, object]]) -> dict[str, object]:
    import hashlib

    content = b'{"bomFormat":"CycloneDX"}'
    return {
        "report_id": 7,
        "engagement_id": "engagement-1",
        "sha256": hashlib.sha256(content).hexdigest(),
        "content": content,
        "size_bytes": len(content),
        "document": {"format": "cyclonedx"},
        "components": components,
    }


def test_sbom_resolver_requires_non_empty_normalized_component_inventory() -> None:
    with pytest.raises(ValueError, match="non-empty normalized component inventory"):
        resolve_core_evidence_sources(
            "engagement-1",
            [{"source_type": "sbom_report_artifact", "source_id": "7"}],
            load_kubernetes_analysis=lambda _engagement_id, _analysis_id: None,
            load_sbom_document=lambda _engagement_id, _report_id: _sbom_record([]),
        )


@pytest.mark.parametrize(
    "component",
    [
        {},
        {"name": "requests"},
        {"name": " ", "source_format": "cyclonedx"},
        {"name": "requests", "source_format": "spdx"},
    ],
)
def test_sbom_resolver_rejects_unidentified_or_mismatched_component_records(
    component: dict[str, object],
) -> None:
    with pytest.raises(ValueError, match="non-empty normalized component inventory"):
        resolve_core_evidence_sources(
            "engagement-1",
            [{"source_type": "sbom_report_artifact", "source_id": "7"}],
            load_kubernetes_analysis=lambda _engagement_id, _analysis_id: None,
            load_sbom_document=lambda _engagement_id, _report_id: _sbom_record(
                [component]
            ),
        )


def test_sbom_resolver_preserves_valid_component_inventory() -> None:
    component = {
        "name": "requests",
        "version": "2.31.0",
        "purl": "pkg:pypi/requests@2.31.0",
        "source_format": "cyclonedx",
    }
    result = resolve_core_evidence_sources(
        "engagement-1",
        [{"source_type": "sbom_report_artifact", "source_id": "7"}],
        load_kubernetes_analysis=lambda _engagement_id, _analysis_id: None,
        load_sbom_document=lambda _engagement_id, _report_id: _sbom_record(
            [component]
        ),
    )
    source = result["source.components"]["sources"][0]
    assert source["component_count"] == 1
    assert source["components"] == [component]
