import pytest

from vre.core.operation_context import (
    evidence_context_binding,
    task_target_input_key,
)


@pytest.mark.parametrize(
    ("evidence_key", "expected"),
    [
        ("kubernetes.inventory", ("cluster_id", "cluster_id")),
        ("network.dns_records", ("domain", "domain")),
        ("network.subdomains", ("domain", "domain")),
        ("network.resolved_addresses", ("domain", "domain")),
        ("network.services", ("target", "target")),
        ("web.endpoints", ("base_url", "base_url")),
        ("source.code_findings", ("source_ref", "source_ref")),
        ("vulnerability.candidates", ("finding_ref", "finding_ref")),
        ("poc.static_validation", ("finding_ref", "finding_ref")),
        ("access.session_observations", ("session_ref", "session_ref")),
        ("internal.host_inventory", ("session_ref", "session_ref")),
        ("privilege.escalation_candidates", ("session_ref", "session_ref")),
        ("persistence.candidates", ("host_ref", "host_ref")),
        ("post_exploitation.observations", ("session_ref", "session_ref")),
        ("lateral.movement_candidates", ("network_ref", "network_ref")),
        ("report.draft", None),
    ],
)
def test_evidence_context_bindings_are_centralized(evidence_key, expected):
    assert evidence_context_binding(evidence_key) == expected


@pytest.mark.parametrize(
    ("operation_id", "expected"),
    [
        ("network.dns_resolution", "domain"),
        ("network.subdomain_enumeration", "domain"),
        ("network.service_inventory", "target"),
        ("web.vulnerability_scan", "base_url"),
        ("source.code_review", "source_ref"),
        ("internal.environment_review", None),
        ("report.evidence_synthesis", None),
    ],
)
def test_task_target_bindings_are_centralized(operation_id, expected):
    assert task_target_input_key(operation_id) == expected
