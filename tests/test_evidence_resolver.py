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
