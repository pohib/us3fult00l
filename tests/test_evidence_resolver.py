from __future__ import annotations

import pytest

from vre.core.evidence_resolver import (
    resolve_core_evidence_sources,
    resolve_core_worker_report_evidence,
)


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


def _worker_task_and_report(*, target: str = "192.0.2.10"):
    from types import SimpleNamespace

    task = SimpleNamespace(
        task_id="task-00000000-0000-0000-0000-000000000001",
        engagement_id="engagement-1",
        attempt=2,
        status="succeeded",
        tool_id="nmap",
        target=target,
        result={
            "report_id": 41,
            "parsed": {
                "hosts": [{"address": "192.0.2.10", "hostname": "edge.example.test"}],
                "services": [{
                    "host": "192.0.2.10", "port": 443, "protocol": "tcp",
                    "service": "https",
                }],
            },
        },
    )
    report = {
        "report_id": 41,
        "engagement_id": "engagement-1",
        "origin_task_id": task.task_id,
        "origin_task_attempt": 2,
        "parser": "nmap_xml",
        "hosts": [{"address": "192.0.2.10", "hostname": "edge.example.test"}],
        "services": [{
            "fingerprint": {
                "host": "192.0.2.10", "port": 443, "protocol": "tcp",
                "service": "https",
            },
        }],
    }
    return task, report


def test_worker_report_fallback_requires_task_report_lineage_and_target_binding():
    task, report = _worker_task_and_report()

    result = resolve_core_worker_report_evidence(
        "engagement-1", task, report, target="192.0.2.10"
    )

    assert set(result) == {"network.hosts", "network.services"}
    provenance = result["network.services"]["sources"][0]
    assert provenance["task_id"] == task.task_id
    assert provenance["task_attempt"] == 2
    assert provenance["target_binding_verified"] is True
    assert provenance["report_lineage_verified"] is True
    assert provenance["raw_source_integrity_verified"] is False
    assert len(provenance["normalized_result_sha256"]) == 64


def test_worker_report_fallback_rejects_foreign_attempt_and_out_of_scope_hosts():
    task, report = _worker_task_and_report()
    report["origin_task_attempt"] = 1
    with pytest.raises(ValueError, match="Task ownership or attempt"):
        resolve_core_worker_report_evidence(
            "engagement-1", task, report, target="192.0.2.10"
        )

    task, report = _worker_task_and_report()
    with pytest.raises(ValueError, match="does not match the original Task target"):
        resolve_core_worker_report_evidence(
            "engagement-1", task, report, target="192.0.2.11"
        )
